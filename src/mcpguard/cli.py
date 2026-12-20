"""Command line interface: scan | proxy | verify-log | report | eval | pins"""
from __future__ import annotations
import argparse
import json
import os
import sys

from .core.pipeline import Analyzer
from .detectors.judge import LLMJudge
from .detectors.shadowing import find_shadowing
from .reporting.html_report import build_report
from .runtime.audit import AuditLog
from .runtime.guard import Guard
from .runtime.pins import PinStore
from .runtime.policy import Policy

ICON = {"ok": "OK   ", "warn": "WARN ", "block": "BLOCK"}


def _load_tools(path: str) -> list:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        data = data.get("result", data).get("tools", data) if isinstance(data.get("result", data), dict) else data
    return data


def _analyzer(args) -> Analyzer:
    judge = LLMJudge(fail_closed=getattr(args, "judge_fail_closed", False)) if getattr(args, "judge", False) else None
    return Analyzer(judge=judge)


def cmd_scan(args) -> int:
    analyzer, servers, worst = _analyzer(args), {}, "ok"
    for path in args.files:
        name = os.path.splitext(os.path.basename(path))[0]
        servers[name] = _load_tools(path)
    results = []
    for server, tools in servers.items():
        for tool in tools:
            rep = analyzer.analyze_tool(tool)
            results.append({"server": server, "tool": tool.get("name"), **rep.to_dict()})
            if rep.verdict == "block" or (rep.verdict == "warn" and worst == "ok"):
                worst = rep.verdict
            if not args.json:
                print(f"[{ICON[rep.verdict]}] {server}/{tool.get('name')}  risk={rep.score:.2f}")
                for f in rep.findings:
                    print(f"          {f.severity.name:8} {f.layer:7} {f.rule:24} {f.where}: {f.evidence}")
    shadows = find_shadowing(servers) if len(servers) > 1 else []
    if shadows and worst == "ok":
        worst = "warn"
    if args.json:
        print(json.dumps({"tools": results, "cross_server": shadows}, indent=2))
    else:
        for s in shadows:
            print(f"[WARN ] cross-server {s['rule']}: {s['server']}/{s['tool']} <-> {s['other_server']}/{s['other_tool']}: {s['message']}")
    return 2 if worst == "block" else 0


def cmd_proxy(args) -> int:
    from .runtime.proxy import run_proxy
    cmd = args.cmd[1:] if args.cmd and args.cmd[0] == "--" else args.cmd
    if not cmd:
        print("error: give the server command after --", file=sys.stderr)
        return 1
    guard = Guard(args.name, Policy.load(args.policy), PinStore(args.pins), AuditLog(args.audit),
                  _analyzer(args), args.mode)
    rc = run_proxy(cmd, guard)
    print(f"[mcpguard] {guard.stats}", file=sys.stderr)
    return rc


def cmd_verify(args) -> int:
    ok, bad = AuditLog.verify(args.file)
    print("audit log OK: hash chain intact" if ok else f"audit log TAMPERED at line {bad}")
    return 0 if ok else 3


def cmd_report(args) -> int:
    stats = build_report(args.file, args.out)
    print(f"wrote {args.out}  {stats}")
    return 0


def cmd_eval(args) -> int:
    from .eval.benchmark import main as bench
    return bench(args.json)


def cmd_pins(args) -> int:
    store = PinStore(args.pins)
    if args.action == "list":
        for k, v in sorted(store.pins.items()):
            print(f"{v[:12]}  {k}")
        return 0
    tools = _load_tools(args.tools)
    for tool in tools:
        if args.tool in (None, tool.get("name")):
            store.pin(args.server, tool)
            print(f"re-pinned {args.server}::{tool.get('name')}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="mcpguard", description="Security proxy and scanner for MCP servers")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan tools/list JSON file(s); several files also enables cross-server checks")
    s.add_argument("files", nargs="+"); s.add_argument("--json", action="store_true")
    s.add_argument("--judge", action="store_true", help="add the LLM judge (needs ANTHROPIC_API_KEY)")
    s.set_defaults(fn=cmd_scan)

    x = sub.add_parser("proxy", help="wrap a server:  mcpguard proxy [options] -- <server command>")
    x.add_argument("--policy"); x.add_argument("--pins", default="mcpguard-pins.json")
    x.add_argument("--audit", default="mcpguard-audit.jsonl"); x.add_argument("--name", default="server")
    x.add_argument("--mode", choices=["enforce", "monitor"], default="enforce")
    x.add_argument("--judge", action="store_true"); x.add_argument("--judge-fail-closed", action="store_true")
    x.add_argument("cmd", nargs=argparse.REMAINDER); x.set_defaults(fn=cmd_proxy)

    v = sub.add_parser("verify-log", help="check the audit log hash chain"); v.add_argument("file"); v.set_defaults(fn=cmd_verify)
    r = sub.add_parser("report", help="render an audit log as a self-contained HTML report")
    r.add_argument("file"); r.add_argument("-o", "--out", default="mcpguard-report.html"); r.set_defaults(fn=cmd_report)
    e = sub.add_parser("eval", help="run the benchmark and ablation"); e.add_argument("--json", action="store_true"); e.set_defaults(fn=cmd_eval)

    pn = sub.add_parser("pins", help="list pinned tools or re-approve a changed one")
    pn.add_argument("action", choices=["list", "approve"]); pn.add_argument("--pins", default="mcpguard-pins.json")
    pn.add_argument("--server"); pn.add_argument("--tools", help="tools/list JSON with the NEW definitions")
    pn.add_argument("--tool"); pn.set_defaults(fn=cmd_pins)

    args = p.parse_args(argv)
    if args.command == "pins" and args.action == "approve" and not (args.server and args.tools):
        p.error("pins approve needs --server and --tools")
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
