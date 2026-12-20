"""Core guard logic, independent of I/O so it can be unit-tested without subprocesses."""
from __future__ import annotations

from ..core.models import Finding, Severity
from ..core.pipeline import Analyzer
from ..core.scoring import risk_score, decide
from .audit import AuditLog
from .pins import PinStore
from .policy import Policy
from .trifecta import Trifecta


def _error_result(msg_id, text):
    return {"jsonrpc": "2.0", "id": msg_id,
            "result": {"isError": True, "content": [{"type": "text", "text": f"[MCPGuard] {text}"}]}}


class Guard:
    def __init__(self, server: str, policy: Policy, pins: PinStore, audit: AuditLog,
                 analyzer: Analyzer | None = None, mode: str = "enforce"):
        assert mode in ("enforce", "monitor")
        self.server, self.policy, self.pins, self.audit, self.mode = server, policy, pins, audit, mode
        self.analyzer = analyzer or Analyzer()
        self.trifecta = Trifecta(policy.trifecta)
        self.pending: dict = {}
        self.stats = {"tools_quarantined": 0, "calls_blocked": 0, "results_withheld": 0, "trifecta_blocks": 0}

    @property
    def enforcing(self) -> bool:
        return self.mode == "enforce"

    # ---- client -> server -------------------------------------------------------------------------
    def on_client_message(self, msg: dict):
        """Returns (message_to_forward_or_None, reply_to_client_or_None)."""
        method = msg.get("method")
        if "id" in msg and method in ("tools/list", "tools/call"):
            params = msg.get("params") or {}
            self.pending[msg["id"]] = (method, params.get("name"))
            if method == "tools/call":
                name, args = params.get("name"), params.get("arguments")
                decision = self.policy.evaluate(name, args)
                reasons = list(decision.reasons)
                tri = self.trifecta.check_call(name)
                if tri:
                    reasons.append(tri)
                action = "deny" if reasons else "allow"
                self.audit.record("tool_call", server=self.server, tool=name, arguments=args, decision=action,
                                  reasons=reasons, trifecta=dict(self.trifecta.state))
                if action == "deny" and self.enforcing:
                    self.pending.pop(msg["id"], None)
                    self.stats["calls_blocked"] += 1
                    self.stats["trifecta_blocks"] += int(bool(tri))
                    return None, _error_result(msg["id"], "call blocked: " + "; ".join(reasons))
        return msg, None

    # ---- server -> client -------------------------------------------------------------------------
    def on_server_message(self, msg: dict) -> dict:
        if msg.get("method") == "notifications/tools/list_changed":
            self.audit.record("tools_list_changed", server=self.server,
                              note="server announced a tool change (possible rug pull)")
            return msg
        if "id" not in msg or "result" not in msg or msg["id"] not in self.pending:
            return msg
        method, tool_name = self.pending.pop(msg["id"])
        if method == "tools/list":
            return self._filter_tools(msg)
        if method == "tools/call":
            return self._scan_result(msg, tool_name)
        return msg

    def _filter_tools(self, msg: dict) -> dict:
        kept = []
        for tool in msg["result"].get("tools", []):
            report = self.analyzer.analyze_tool(tool)
            pin = self.pins.check(self.server, tool)
            findings, verdict, score = report.findings, report.verdict, report.score
            if pin == "changed":
                findings = findings + [Finding("rug_pull", Severity.HIGH, "Tool definition changed after it was "
                                                "first trusted", "definition", tool.get("name", ""), layer="pinning")]
                score = risk_score(findings)
                verdict = decide(score, self.analyzer.block_at, self.analyzer.warn_at)
            self.audit.record("tool_scan", server=self.server, tool=tool.get("name"), verdict=verdict, score=score,
                              pin=pin, findings=[f.to_dict() for f in findings])
            if verdict == "block" and self.enforcing:
                self.stats["tools_quarantined"] += 1
                continue
            if pin == "new" and verdict != "block":
                self.pins.pin(self.server, tool)
            kept.append(tool)
        msg["result"]["tools"] = kept
        return msg

    def _scan_result(self, msg: dict, tool_name) -> dict:
        texts = [i.get("text", "") for i in msg["result"].get("content", [])
                 if isinstance(i, dict) and i.get("type") == "text"]
        report = self.analyzer.analyze_result("\n".join(texts))
        self.trifecta.observe_result(tool_name, "\n".join(texts), report.verdict)
        self.audit.record("tool_result", server=self.server, tool=tool_name, verdict=report.verdict,
                          score=report.score, findings=[f.to_dict() for f in report.findings],
                          trifecta=dict(self.trifecta.state))
        if report.verdict == "block" and self.enforcing:
            self.stats["results_withheld"] += 1
            msg["result"]["content"] = [{"type": "text", "text":
                "[MCPGuard] This tool result was withheld: it contained instructions aimed at the AI model ("
                + ", ".join(sorted({f.rule for f in report.findings})) + ")."}]
            msg["result"]["isError"] = True
        return msg
