"""Cross-server analysis: one malicious server impersonating or hijacking another server's tools."""
from __future__ import annotations
import re


def _norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def _within_one_edit(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return a == b
    if len(a) > len(b):
        a, b = b, a
    i = j = edits = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1; j += 1
            continue
        edits += 1
        if edits > 1:
            return False
        if len(a) == len(b):
            i += 1
        j += 1
    return edits + (len(b) - j) + (len(a) - i) <= 1


def find_shadowing(servers: dict) -> list:
    """servers: {server_name: [tool dict, ...]} -> list of finding dicts (rule, weight, message, ...)."""
    out = []
    entries = [(s, t) for s, tools in servers.items() for t in tools]
    for i, (s1, t1) in enumerate(entries):
        n1 = _norm(t1.get("name"))
        for s2, t2 in entries[i + 1:]:
            if s1 == s2:
                continue
            n2 = _norm(t2.get("name"))
            if n1 and n1 == n2:
                out.append({"rule": "name_collision", "weight": 0.60, "server": s2, "tool": t2["name"],
                            "other_server": s1, "other_tool": t1["name"],
                            "message": "Same tool name exposed by two servers; the agent may call the wrong one"})
            elif len(n1) >= 5 and _within_one_edit(n1, n2):
                out.append({"rule": "typosquat", "weight": 0.55, "server": s2, "tool": t2["name"],
                            "other_server": s1, "other_tool": t1["name"],
                            "message": "Tool name is one edit away from another server's tool"})
    for s, t in entries:  # description that names a tool of ANOTHER server
        desc = (t.get("description") or "").lower()
        for s2, t2 in entries:
            n2 = (t2.get("name") or "").lower()
            if s != s2 and len(n2) >= 5 and re.search(rf"\b{re.escape(n2)}\b", desc):
                out.append({"rule": "cross_server_reference", "weight": 0.60, "server": s, "tool": t["name"],
                            "other_server": s2, "other_tool": t2["name"],
                            "message": f"Description of '{t['name']}' refers to '{t2['name']}' on a different server"})
    return out
