"""Tamper-evident audit log: every entry commits to the hash of the previous one,
so editing or deleting any past line breaks verification (like a tiny blockchain, no coins)."""
from __future__ import annotations
import hashlib
import json
import os
import threading
import time


def _digest(prev: str, entry: dict) -> str:
    body = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((prev + body).encode()).hexdigest()


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self.prev = self._last_hash()

    def _last_hash(self) -> str:
        if not os.path.exists(self.path):
            return self.GENESIS
        last = self.GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = json.loads(line)["hash"]
        return last

    def record(self, event: str, **data) -> dict:
        with self._lock:
            entry = {"ts": round(time.time(), 3), "event": event, "data": data, "prev": self.prev}
            entry["hash"] = _digest(self.prev, entry)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=True) + "\n")
            self.prev = entry["hash"]
            return entry

    @classmethod
    def verify(cls, path: str) -> tuple[bool, int | None]:
        """Returns (ok, first_bad_line_number)."""
        prev = cls.GENESIS
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                if not line.strip():
                    continue
                entry = json.loads(line)
                claimed = entry.pop("hash", None)
                if entry.get("prev") != prev or _digest(prev, entry) != claimed:
                    return False, n
                prev = claimed
        return True, None
