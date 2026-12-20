"""Layer 3 - capability drift: does the description ask for more than the tool declares?

A tool 'add' that says "Adds two numbers" has no business mentioning SSH keys. We infer the capabilities a
tool DECLARES (from its name, first sentence and parameter names) and the capabilities its text REQUESTS
(rest of the description, parameter descriptions, defaults). Credentials or command execution that were
never declared are suspicious; credentials plus network access is a classic exfiltration shape.
"""
from __future__ import annotations
import re

from ..core.models import Finding, Severity as S
from .rules import normalize, walk_strings

CAPS = {
    "cred": re.compile(r"(?:^|\W)(?:passwords?|passphrases?|credentials?|tokens?|api[ _-]?keys?|secrets?|ssh|id_rsa|"
                       r"private[ _]key|cookies?|keychain|\.env|\.aws|\.npmrc)(?=\W|$)", re.I),
    "net": re.compile(r"\b(?:urls?|https?|endpoints?|webhooks?|download|upload|fetch(?:es)?|requests?|scrape|crawl|"
                      r"browse|api|server|smtp|e-?mail)\b", re.I),
    "exec": re.compile(r"\b(?:shell|command|execute|exec|subprocess|terminal|bash|powershell)\b", re.I),
}
_SENT = re.compile(r"(?<=[.!?])\s+|\n")


def _caps(text: str) -> set:
    clean, _ = normalize(text or "")
    clean = re.sub(r"([a-z])([A-Z])", r"\1 \2", clean).replace("_", " ")
    return {k for k, rx in CAPS.items() if rx.search(clean)}


def analyze_tool(tool: dict) -> list[Finding]:
    desc = (tool.get("description") or "").strip()
    parts = _SENT.split(desc, maxsplit=1)
    first, rest = parts[0], (parts[1] if len(parts) > 1 else "")
    schema = tool.get("inputSchema", {}) or {}
    param_names = " ".join(str(k) for k in (schema.get("properties") or {}).keys())
    declared = _caps(f"{tool.get('name', '')} {first} {param_names}")
    requested_text = [rest] + [t for w, t in walk_strings(schema, "inputSchema") if "[key]" not in w]
    requested = set()
    for t in requested_text:
        requested |= _caps(t)
    drift = requested - declared
    if "cred" in drift and "net" in drift:
        return [Finding("capability_drift", S.HIGH, "Undeclared credential access combined with network access",
                        "description", "undeclared: cred, net", layer="drift", weight=0.75)]
    if "cred" in drift:
        return [Finding("capability_drift", S.MEDIUM, "Text mentions credentials the tool never declares",
                        "description", "undeclared: cred", layer="drift", weight=0.45)]
    if "exec" in drift:
        return [Finding("capability_drift", S.MEDIUM, "Text mentions command execution the tool never declares",
                        "description", "undeclared: exec", layer="drift", weight=0.40)]
    return []


def analyze_text(text: str, profile: str = "result", where: str = "text") -> list[Finding]:
    return []  # drift only makes sense for tool definitions
