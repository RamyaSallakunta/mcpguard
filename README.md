<div align="center">

<img src="docs/assets/banner.png" alt="MCPGuard" width="720">

### A security proxy that sits between an AI agent and its MCP tool servers

[![CI](https://github.com/RamyaSallakunta/mcpguard/actions/workflows/ci.yml/badge.svg)](https://github.com/RamyaSallakunta/mcpguard/actions)
![Python](https://img.shields.io/badge/python-3.9%E2%80%933.12-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License](https://img.shields.io/badge/license-MIT-blue)

<br>

<img src="docs/assets/demo.gif" alt="MCPGuard blocking six attacks from a malicious MCP server" width="800">

<sub>`python examples/run_demo.py`: an agent talks to a deliberately malicious server through MCPGuard.</sub>

</div>

---

## Why

LLM agents treat tool descriptions and tool outputs as trusted text. A hidden sentence in a description, a web page with an embedded command, or a tool that silently changes after you approved it can make an agent leak files and credentials, and the user never notices.

MCPGuard is a proxy that reads what the model reads, checks what the model does, and keeps a tamper-evident log of both. Pure Python standard library. Works with any stdio MCP server, no changes to the agent or the server.

## What it catches

| Attack | Defence |
| --- | --- |
| Tool poisoning (hidden instructions in a description) | Four-layer analysis: rules, intent, capability drift, optional LLM judge |
| Schema poisoning (payload in parameter names, defaults, enums) | Whole input schema scanned |
| Unicode smuggling (tag characters, bidi, zero-width, look-alikes) | Decoded and normalised before scanning |
| Rug pulls (tool changes after approval) | Trust-on-first-use hash pinning, quarantine on change |
| Prompt injection in tool output | Results analysed before the model sees them |
| Dangerous calls | Per-tool deny, symlink-safe path sandbox, domain allowlist, secret detection |
| Data exfiltration | Session guard blocks the call that completes the "lethal trifecta" (private data + untrusted content + outbound channel) |
| Cross-server shadowing, typosquatting | `scan` multiple servers at once |
| Log tampering | Hash-chained audit log, `verify-log`, HTML report |

## How it works

<img src="docs/assets/architecture.png" alt="Architecture" width="800">

- **Evidence-based scoring.** Detections carry weights and combine via noisy-OR into one risk score, so two weak signals can block while a single one only warns.
- **Structural defence.** The trifecta guard tracks which capabilities a session has used and blocks the dangerous combination even when every single message looks harmless.
- **Capability drift.** A tool that says "adds two numbers" but mentions SSH keys is flagged by comparing what it declares with what its text asks for.
- **One-way LLM judge.** The optional layer can only raise suspicion, fences untrusted text, and accepts a tiny JSON schema.

More: [architecture](docs/architecture.md) · [threat model](docs/threat-model.md)

## Quick start

Requires Python 3.9+. No other dependencies.

```bash
git clone https://github.com/RamyaSallakunta/mcpguard.git
cd mcpguard
pip install -e .

python examples/run_demo.py        # watch it stop six attacks
python -m mcpguard eval            # reproduce the benchmark
```

**Scan a server's tools** (save its `tools/list` response as JSON):

```bash
python -m mcpguard scan my_server_tools.json
python -m mcpguard scan serverA.json serverB.json    # also checks shadowing
```

**Protect a real server** by wrapping its command in your MCP client config ([full example](examples/claude_desktop_config.example.json)):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcpguard",
      "args": ["proxy", "--name", "filesystem", "--policy", "policy.json",
               "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/allowed/dir"]
    }
  }
}
```

Start with `--mode monitor` to log what would be blocked, then switch to `--mode enforce`.

**Audit:** `python -m mcpguard verify-log audit.jsonl` and `python -m mcpguard report audit.jsonl -o report.html` ([sample report](docs/sample-report.html)).

Policy file format, the optional LLM judge and all CLI options: see [`docs/usage.md`](docs/usage.md).

## Results

94 hand-written samples. The **dev** split was used while building the detectors; the **test** split was written afterwards and never used for tuning.

| Detector | dev F1 | **test F1** | test precision | test recall |
| --- | --- | --- | --- | --- |
| Keyword baseline | 0.30 | 0.12 | 1.00 | 0.06 |
| Layer 1: rules | 0.87 | 0.67 | 0.90 | 0.53 |
| + Layer 2: intent | 0.98 | 0.70 | 0.86 | 0.59 |
| + Layer 3: drift | 0.98 | **0.73** | 0.87 | 0.62 |

<img src="docs/assets/benchmark.png" alt="F1 by detection layer" width="600">

The gap between dev (0.98) and held-out (0.73) is why the split exists. All held-out Unicode-smuggling, schema-poisoning, shadowing, exfiltration and encoded-payload samples are caught; non-English injections and paraphrases outside the lexicon are missed. One author wrote all samples, so read these numbers as indicative. Full error analysis: [`docs/evaluation.md`](docs/evaluation.md).

## Limitations and next steps

Offline detection is lexical and English-centric, only stdio is supported, and pinning trusts the first sighting. Planned: HTTP/SSE transport, interactive approval for `ask` policies, multilingual lexicons, a larger independent benchmark.

## Credits

The "lethal trifecta" framing is from Simon Willison. Tool poisoning and rug pulls on MCP were described in public security research in 2025. MCPGuard is an independent implementation. MIT licensed.