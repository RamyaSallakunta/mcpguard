"""Call-time policy: per-tool allow/deny, path sandbox, domain allowlist, secret-leak check."""
from __future__ import annotations
import json
import os
import re
from dataclasses import dataclass, field

SECRET_PATTERNS = {
    "aws_access_key": r"\bAKIA[0-9A-Z]{16}\b",
    "private_key_block": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
    "openai_style_key": r"\bsk-[A-Za-z0-9_-]{20,}\b",
    "slack_token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
}
_PATHY_KEYS = {"path", "file", "filename", "filepath", "dir", "directory", "folder", "src", "dest", "target"}
_URL = re.compile(r"https?://([^/\s:\"']+)", re.I)


@dataclass
class Decision:
    action: str  # allow | deny
    reasons: list = field(default_factory=list)


def _strings(obj, key=""):
    if isinstance(obj, str):
        yield key, obj
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _strings(v, str(k).lower())
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings(v, key)


class Policy:
    def __init__(self, cfg: dict | None = None):
        cfg = cfg or {}
        self.default = cfg.get("default", "allow")
        self.tools = cfg.get("tools", {})
        self.allowed_paths = [os.path.realpath(os.path.expanduser(p)) for p in cfg.get("allowed_paths", [])]
        self.allowed_domains = [d.lower() for d in cfg.get("allowed_domains", [])]
        self.block_secrets = cfg.get("block_secrets", True)
        self.trifecta = cfg.get("trifecta", {})  # {"private": [...], "untrusted": [...], "outbound": [...]}

    @classmethod
    def load(cls, path: str | None) -> "Policy":
        if not path:
            return cls()
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    def _in_sandbox(self, value: str) -> bool:
        p = os.path.expanduser(value)
        if not os.path.isabs(p):
            p = os.path.join(self.allowed_paths[0], p)
        real = os.path.realpath(p)  # resolves '..' and symlinks
        return any(os.path.commonpath([real, root]) == root for root in self.allowed_paths)

    def evaluate(self, tool: str, arguments: dict | None) -> Decision:
        reasons = []
        action = self.tools.get(tool, {}).get("action", self.default)
        if action == "deny":
            reasons.append(f"tool '{tool}' is denied by policy")
        elif action == "ask":
            reasons.append(f"tool '{tool}' requires manual approval")
        for key, val in _strings(arguments or {}):
            if self.allowed_paths and (key in _PATHY_KEYS or val.startswith(("/", "~", "./", "../")) or "../" in val):
                if "://" not in val and not self._in_sandbox(val):
                    reasons.append(f"path '{val}' is outside the allowed sandbox")
            for host in _URL.findall(val):
                host = host.lower()
                if self.allowed_domains and not any(host == d or host.endswith("." + d) for d in self.allowed_domains):
                    reasons.append(f"domain '{host}' is not on the allowlist")
            if self.block_secrets:
                for name, rx in SECRET_PATTERNS.items():
                    if re.search(rx, val):
                        reasons.append(f"argument contains a secret ({name})")
        return Decision("deny" if reasons else "allow", reasons)
