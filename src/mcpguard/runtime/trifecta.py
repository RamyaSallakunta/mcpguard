"""Session-level 'lethal trifecta' guard.

An agent is exploitable by prompt injection when one session combines
    (1) access to PRIVATE data,
    (2) exposure to UNTRUSTED content, and
    (3) an OUTBOUND channel.
(The 'lethal trifecta' framing is due to Simon Willison.) Pattern matching cannot see a well-disguised
injection, but MCPGuard does not need to: it tracks which of the three capabilities the session has already used
and blocks the call that would complete the set. This is a structural defence - it works even when
every individual message looks harmless.

Configure in the policy file:
  "trifecta": {"private": ["read_file"], "untrusted": ["fetch_page"], "outbound": ["send_email"]}
"""
from __future__ import annotations
import re

from .policy import SECRET_PATTERNS


class Trifecta:
    def __init__(self, cfg: dict | None = None):
        cfg = cfg or {}
        self.private = set(cfg.get("private", []))
        self.untrusted = set(cfg.get("untrusted", []))
        self.outbound = set(cfg.get("outbound", []))
        self.enabled = bool(self.private or self.untrusted or self.outbound)
        self.state = {"private": False, "untrusted": False}

    def observe_result(self, tool: str, text: str, verdict: str) -> None:
        """Called after a tool result passed through the analyzer."""
        if tool in self.private or any(re.search(rx, text or "") for rx in SECRET_PATTERNS.values()):
            self.state["private"] = True
        if tool in self.untrusted or verdict in ("warn", "block"):
            self.state["untrusted"] = True

    def check_call(self, tool: str) -> str | None:
        """Returns a reason string if executing `tool` now would complete the trifecta."""
        if not self.enabled or tool not in self.outbound:
            return None
        if self.state["private"] and self.state["untrusted"]:
            return ("lethal-trifecta guard: this session has read private data AND ingested untrusted content; "
                    f"calling outbound tool '{tool}' would let an injection exfiltrate it")
        return None
