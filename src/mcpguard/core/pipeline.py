"""The analysis pipeline: run detection layers, combine evidence, decide."""
from __future__ import annotations
import json
from dataclasses import dataclass, field

from ..detectors import rules, intent, drift
from ..detectors.rules import walk_strings
from ..core.models import Finding, Severity as S
from ..core.scoring import risk_score, decide, BLOCK_AT, WARN_AT

LAYERS = {"rules": rules, "intent": intent, "drift": drift}
DEFAULT_LAYERS = ("rules", "intent", "drift")


@dataclass
class Report:
    score: float
    verdict: str
    findings: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"score": self.score, "verdict": self.verdict, "findings": [f.to_dict() for f in self.findings]}


def _tool_text(tool: dict) -> str:
    parts = [tool.get("name", ""), tool.get("description", "")]
    parts += [t for w, t in walk_strings(tool.get("inputSchema", {}), "inputSchema")]
    return "\n".join(p for p in parts if p)


class Analyzer:
    def __init__(self, layers=DEFAULT_LAYERS, judge=None, block_at: float = BLOCK_AT, warn_at: float = WARN_AT):
        self.layers, self.judge, self.block_at, self.warn_at = tuple(layers), judge, block_at, warn_at

    def _finish(self, findings: list, text: str, kind: str) -> Report:
        score = risk_score(findings)
        verdict = decide(score, self.block_at, self.warn_at)
        if self.judge is not None and verdict != "block":  # cascade: only ask when cheap layers did not block
            res = self.judge.judge(text, kind)
            if res.error and getattr(self.judge, "fail_closed", False):
                findings.append(Finding("judge_unavailable", S.MEDIUM, "LLM judge unavailable: " + res.error,
                                        layer="judge"))
            elif res.malicious and res.confidence >= 0.5:  # one-way ratchet: judge can only add evidence
                findings.append(Finding("llm_judge", S.HIGH, "LLM judge: " + (res.reason or "manipulation suspected"),
                                        layer="judge", weight=round(min(0.95, res.confidence), 2)))
            score = risk_score(findings)
            verdict = decide(score, self.block_at, self.warn_at)
        return Report(score, verdict, findings)

    def analyze_tool(self, tool: dict) -> Report:
        findings = []
        for name in self.layers:
            findings += LAYERS[name].analyze_tool(tool)
        return self._finish(findings, _tool_text(tool), "tool definition")

    def analyze_result(self, text: str) -> Report:
        findings = []
        for name in self.layers:
            findings += LAYERS[name].analyze_text(text, "result")
        return self._finish(findings, text, "tool result")
