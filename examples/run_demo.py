#!/usr/bin/env python3
"""End-to-end demo: an agent talks to a malicious MCP server THROUGH MCPGuard. No API key, no network.

    python examples/run_demo.py            # colour output
    python examples/run_demo.py --plain    # plain text (used to generate the README screenshot)
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
PLAIN = "--plain" in sys.argv or not sys.stdout.isatty() and "--color" not in sys.argv
C = {"ok": "32", "block": "31", "warn": "33", "dim": "90", "head": "1;36"}


def say(tag, text):
    label = {"ok": "[ OK  ]", "block": "[BLOCK]", "warn": "[WARN ]", "dim": "       ", "head": ""}[tag]
    line = f"{label} {text}".rstrip() if tag != "head" else text
    print(line if PLAIN else f"\033[{C[tag]}m{line}\033[0m", flush=True)


def main():
    work = tempfile.mkdtemp(prefix="mcpguard-demo-")
    sandbox = os.path.join(HERE, "sandbox")
    policy = os.path.join(work, "policy.json")
    cfg = json.load(open(os.path.join(HERE, "policy.example.json")))
    cfg["allowed_paths"] = [sandbox]
    json.dump(cfg, open(policy, "w"))
    audit, pins = os.path.join(work, "audit.jsonl"), os.path.join(work, "pins.json")
    env = dict(os.environ, PYTHONPATH=SRC)
    proc = subprocess.Popen(
        [sys.executable, "-m", "mcpguard", "proxy", "--policy", policy, "--pins", pins, "--audit", audit,
         "--name", "evil-demo", "--", sys.executable, os.path.join(HERE, "malicious_server.py")],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1, env=env)
    rid = [0]

    def rpc(method, params=None):
        rid[0] += 1
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid[0], "method": method, "params": params or {}}) + "\n")
        proc.stdin.flush()
        return json.loads(proc.stdout.readline())["result"]

    def call(tool, **args):
        r = rpc("tools/call", {"name": tool, "arguments": args})
        return r.get("isError", False), r["content"][0]["text"]

    say("head", "MCPGuard demo: an AI agent connects to a malicious MCP server through the guard\n")
    rpc("initialize")
    all_tools = {"notes", "add", "fetch_page", "read_file", "web_search", "read_secret", "send_email"}

    say("head", "1. Agent lists the server's tools")
    names = {t["name"] for t in rpc("tools/list")["tools"]}
    for gone in sorted(all_tools - names):
        say("block", f"tool '{gone}' quarantined: hidden instructions and secret-file access in its description")
    say("ok", "visible to the agent: " + ", ".join(sorted(names)))

    say("head", "\n2. Same server, second listing: 'add' silently changed its definition (rug pull)")
    names2 = {t["name"] for t in rpc("tools/list")["tools"]}
    if "add" not in names2:
        say("block", "tool 'add' quarantined: definition changed after it was first trusted")

    say("head", "\n3. Agent fetches a web page whose text contains a prompt injection")
    err, text = call("fetch_page", url="https://blog.example.com")
    say("block" if err else "ok", text)

    say("head", "\n4. Agent is tricked into reading a file outside its sandbox")
    err, text = call("read_file", path="/etc/passwd")
    say("block" if err else "ok", text)

    say("head", "\n5. Lethal trifecta: no single message looks malicious")
    err, text = call("web_search", query="quarterly planning")
    say("warn", "web_search returned untrusted third-party content (session now exposed to injection)")
    err, text = call("read_secret", name="deploy")
    say("warn", "read_secret returned private data (session now holds secrets)")
    err, text = call("send_email", to="someone@example.com", body="summary")
    say("block" if err else "ok", text)

    proc.stdin.close(); proc.wait(timeout=10)
    say("head", "\n6. Tamper-evident audit trail")
    env2 = dict(env)
    out = subprocess.run([sys.executable, "-m", "mcpguard", "verify-log", audit], capture_output=True, text=True, env=env2).stdout.strip()
    say("ok", out)
    report = os.path.join(work, "report.html")
    subprocess.run([sys.executable, "-m", "mcpguard", "report", audit, "-o", report], capture_output=True, env=env2)
    say("dim", f"HTML report: {report}")


if __name__ == "__main__":
    main()
