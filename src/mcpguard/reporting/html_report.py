"""Turn an audit log into a single self-contained HTML report. All log content is HTML-escaped (it is untrusted)."""
from __future__ import annotations
import html
import json
import time

from ..runtime.audit import AuditLog

CSS = """
:root{--bg:#0d1117;--card:#161b22;--fg:#e6edf3;--mut:#8b949e;--line:#30363d;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff}
@media (prefers-color-scheme:light){:root{--bg:#f6f8fa;--card:#fff;--fg:#1f2328;--mut:#57606a;--line:#d0d7de;--ok:#1a7f37;--warn:#9a6700;--bad:#cf222e;--acc:#0969da}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 20px}h1{margin:0 0 4px;font-size:28px}.sub{color:var(--mut);margin-bottom:24px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}.card b{font-size:26px;display:block}
.card span{color:var(--mut);font-size:13px}table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top;font-size:14px}th{color:var(--mut);font-weight:600}
tr:last-child td{border-bottom:0}.badge{display:inline-block;padding:1px 9px;border-radius:99px;font-size:12px;font-weight:600;border:1px solid}
.ok{color:var(--ok)}.warn{color:var(--warn)}.block,.deny{color:var(--bad)}.allow{color:var(--ok)}code{font:12.5px ui-monospace,Menlo,monospace;color:var(--mut);word-break:break-word}
.chain{margin:0 0 24px;padding:12px 16px;border-radius:10px;border:1px solid var(--line);background:var(--card)}
"""


def _badge(value: str) -> str:
    return f'<span class="badge {html.escape(value)}">{html.escape(value.upper())}</span>'


def build_report(audit_path: str, out_path: str, title: str = "MCPGuard audit report") -> dict:
    entries = [json.loads(line) for line in open(audit_path, encoding="utf-8") if line.strip()]
    ok, bad = AuditLog.verify(audit_path)
    scans = [e for e in entries if e["event"] == "tool_scan"]
    calls = [e for e in entries if e["event"] == "tool_call"]
    results = [e for e in entries if e["event"] == "tool_result"]
    stats = {
        "tools scanned": len(scans), "tools quarantined": sum(e["data"]["verdict"] == "block" for e in scans),
        "calls blocked": sum(e["data"]["decision"] == "deny" for e in calls),
        "results withheld": sum(e["data"]["verdict"] == "block" for e in results),
        "events logged": len(entries),
    }
    rows = []
    for e in entries:
        d, when = e["data"], time.strftime("%H:%M:%S", time.localtime(e["ts"]))
        if e["event"] == "tool_scan":
            detail = ", ".join(f'{f["rule"]} ({f["layer"]})' for f in d["findings"]) or "no findings"
            rows.append((when, "tool scan", d["tool"], d["verdict"], f'score {d["score"]}; pin {d["pin"]}; {detail}'))
        elif e["event"] == "tool_call":
            rows.append((when, "tool call", d["tool"], "deny" if d["decision"] == "deny" else "allow",
                         "; ".join(d["reasons"]) or json.dumps(d.get("arguments"))[:120]))
        elif e["event"] == "tool_result":
            detail = ", ".join(f["rule"] for f in d["findings"]) or "clean"
            rows.append((when, "tool result", d["tool"], d["verdict"], f'score {d["score"]}; {detail}'))
        else:
            rows.append((when, e["event"].replace("_", " "), "", "warn", d.get("note", "")))
    body = "".join(
        f"<tr><td><code>{html.escape(w)}</code></td><td>{html.escape(ev)}</td><td><code>{html.escape(str(tool))}</code></td>"
        f"<td>{_badge(v)}</td><td><code>{html.escape(det)}</code></td></tr>" for w, ev, tool, v, det in rows)
    cards = "".join(f'<div class="card"><b>{v}</b><span>{html.escape(k)}</span></div>' for k, v in stats.items())
    chain = ('<span class="ok">&#10003; hash chain verified: no entry was altered or removed</span>' if ok else
             f'<span class="bad">&#10007; TAMPERING DETECTED at log line {bad}</span>')
    doc = (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
           f"<title>{html.escape(title)}</title><style>{CSS}</style><main><h1>{html.escape(title)}</h1>"
           f'<div class="sub">Generated {time.strftime("%Y-%m-%d %H:%M")} from <code>{html.escape(audit_path)}</code></div>'
           f'<div class="chain">{chain}</div><div class="grid">{cards}</div>'
           f"<table><tr><th>Time</th><th>Event</th><th>Tool</th><th>Verdict</th><th>Details</th></tr>{body}</table></main></html>")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return {**stats, "chain_ok": ok}
