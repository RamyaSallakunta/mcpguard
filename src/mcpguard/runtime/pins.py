"""Trust-on-first-use pinning of tool definitions, to catch 'rug pulls':
a server shows a harmless tool at install time, then silently changes it later."""
from __future__ import annotations
import hashlib
import json
import os


def fingerprint(tool: dict) -> str:
    core = {"name": tool.get("name"), "description": tool.get("description"),
            "inputSchema": tool.get("inputSchema")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


class PinStore:
    def __init__(self, path: str | None = None):
        self.path = path
        self.pins: dict[str, str] = {}
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                self.pins = json.load(fh)

    def _save(self):
        if self.path:
            with open(self.path, "w", encoding="utf-8") as fh:
                json.dump(self.pins, fh, indent=2, sort_keys=True)

    def check(self, server: str, tool: dict) -> str:
        """'new' | 'match' | 'changed'"""
        known = self.pins.get(f"{server}::{tool.get('name')}")
        if known is None:
            return "new"
        return "match" if known == fingerprint(tool) else "changed"

    def pin(self, server: str, tool: dict):
        self.pins[f"{server}::{tool.get('name')}"] = fingerprint(tool)
        self._save()
