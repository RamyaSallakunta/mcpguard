"""stdio proxy: sits between an MCP client (agent) and a real MCP server process."""
from __future__ import annotations
import json
import subprocess
import sys
import threading

from .guard import Guard


def run_proxy(cmd: list[str], guard: Guard) -> int:
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=sys.stderr, text=True, bufsize=1)
    out_lock = threading.Lock()

    def to_client(obj_or_line):
        line = obj_or_line if isinstance(obj_or_line, str) else json.dumps(obj_or_line)
        with out_lock:
            sys.stdout.write(line.rstrip("\n") + "\n")
            sys.stdout.flush()

    def client_to_server():
        try:
            for line in sys.stdin:
                if not line.strip():
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    proc.stdin.write(line)
                    proc.stdin.flush()
                    continue
                forward, reply = guard.on_client_message(msg)
                if reply is not None:
                    to_client(reply)
                if forward is not None:
                    proc.stdin.write(json.dumps(forward) + "\n")
                    proc.stdin.flush()
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass

    def server_to_client():
        for line in proc.stdout:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                to_client(line)
                continue
            to_client(guard.on_server_message(msg))

    t1 = threading.Thread(target=client_to_server, daemon=True)
    t2 = threading.Thread(target=server_to_client)
    t1.start()
    t2.start()
    t2.join()
    proc.wait()
    return proc.returncode
