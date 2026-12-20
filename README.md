<p align="center"><img src="docs/assets/banner.png" alt="MCPGuard" width="100%"></p>

<p align="center">
  <a href="https://github.com/RamyaSallakunta/mcpguard/actions"><img alt="CI" src="https://github.com/RamyaSallakunta/mcpguard/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.9%20%E2%80%93%203.12-3776AB?logo=python&logoColor=white">
  <img alt="Dependencies" src="https://img.shields.io/badge/runtime%20dependencies-0-brightgreen">
  <img alt="Tests" src="https://img.shields.io/badge/tests-37%20passing-brightgreen">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
</p>

**MCPGuard** is a security proxy that sits between an AI agent and its [MCP](https://modelcontextprotocol.io) tool
servers. It reads what the model reads, polices what the model does, and keeps a tamper-evident record of both.
It is written in pure Python (standard library only) and works with any stdio MCP server, with no changes to the agent or the server.

> **The problem.** Agents trust tool descriptions and tool outputs as if they were instructions. A hidden sentence in a
> description, a web page with an embedded command, or a tool that quietly changes after you approved it can make an agent
> leak files and credentials, and the human never sees it.

<p align="center"><img src="docs/assets/demo-terminal.png" alt="MCPGuard demo run" width="92%"></p>
<p align="center"><sub>Real output of <code>python examples/run_demo.py</code>: an agent talks to a deliberately malicious server through MCPGuard.</sub></p>

## What it does

| Threat | MCPGuard's answer |
|---|---|
| **Tool poisoning**: hidden instructions in a description | Four-layer analysis: rules, intent, capability drift, optional LLM judge |
| **Full-schema poisoning**: payload in parameter names, defaults, enums | The **entire** input schema is scanned, keys and values |
| **Unicode smuggling**: invisible tag characters, bidi, zero-width, full-width look-alikes | Decoded and normalised before scanning |
| **Rug pulls**: a tool changes after you trusted it | Trust-on-first-use hash pinning, quarantine on any change |
| **Prompt injection in tool output** | Results are analysed before the model sees them; bad ones are withheld |
| **Dangerous calls** | Per-tool deny, symlink-safe path sandbox, domain allowlist, secret-in-argument check |
| **Lethal trifecta** exfiltration | Session guard blocks the call that would complete *private data + untrusted content + outbound channel* |
| **Cross-server shadowing and typosquatting** | `scan` several servers at once |
| **Log tampering** | Hash-chained audit log, `verify-log`, self-contained HTML report |

## What is different about it

1. **Evidence, not keyword lists.** Detections carry weights and are combined with a noisy-OR into a risk score, so two weak signals can block while one only warns.
2. **A structural defence for what patterns cannot see.** The [lethal-trifecta](docs/assets/trifecta.png) guard tracks *capabilities used in the session* and blocks the dangerous combination even when every individual message looks harmless.
3. **A judge that cannot be turned against you.** The optional LLM layer is a one-way ratchet (it can only raise suspicion), fences untrusted text, accepts only a tiny JSON schema, and fails open or closed by configuration.
4. **Capability drift.** A tool that says "Adds two numbers" but mentions SSH keys is flagged by comparing what a tool *declares* with what its text *requests*.
5. **An honest evaluation.** A hand-built benchmark with a dev split (used for tuning) and a frozen test split, an ablation of each layer, a threshold sweep and a written error analysis. See [Results](#results).

## Quick start

Requires **Python 3.9 or newer**. There is nothing else to install.

```bash
# 1. get the code
git clone https://github.com/YOUR_USERNAME/mcpguard.git
cd mcpguard

# 2. (optional but recommended) create a virtual environment
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate

# 3. install (editable, no dependencies)
pip install -e .

# 4. watch it stop six attacks on a malicious server (no network, no API key)
python examples/run_demo.py

# 5. run the test suite
python -m unittest discover -s tests -v

# 6. reproduce the benchmark and the ablation
python -m mcpguard eval
```

If you prefer not to install, prefix commands with `PYTHONPATH=src` (for example `PYTHONPATH=src python -m mcpguard eval`).
A `Makefile` wraps the same steps: `make install test eval demo`.

### Scan a server's tools

Save the `tools/list` response of any MCP server as JSON (or a plain list of tool objects) and scan it:

```bash
python -m mcpguard scan my_server_tools.json            # exit code 2 if something is blocked
python -m mcpguard scan serverA.json serverB.json       # also checks cross-server shadowing
python -m mcpguard scan my_server_tools.json --json     # machine-readable
```

### Protect a real server

Replace the server command in your MCP client's configuration by the proxy plus the original command
(full example in [`examples/claude_desktop_config.example.json`](examples/claude_desktop_config.example.json)):

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "mcpguard",
      "args": ["proxy", "--name", "filesystem", "--policy", "/path/to/policy.json",
               "--pins", "/path/to/pins.json", "--audit", "/path/to/audit.jsonl",
               "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/allowed/dir"]
    }
  }
}
```

Start with `--mode monitor` to log what *would* be blocked without interfering, then switch to the default `--mode enforce`.

### Inspect, verify, report

```bash
python -m mcpguard verify-log mcpguard-audit.jsonl        # is the hash chain intact?
python -m mcpguard report mcpguard-audit.jsonl -o report.html   # open report.html in a browser
python -m mcpguard pins list                              # what has been pinned
python -m mcpguard pins approve --server filesystem --tools new_tools.json   # re-trust a changed tool
```

A report generated from the demo is committed at [`docs/sample-report.html`](docs/sample-report.html) (download it and open it locally).

### Optional: add the LLM judge

```bash
export ANTHROPIC_API_KEY=...            # optional: MCPGUARD_JUDGE_MODEL overrides the default model
python -m mcpguard scan tools.json --judge
python -m mcpguard proxy --judge --name srv -- <server command>
```

The judge is only consulted when the offline layers did not already block, results are cached, and it can never lower a score.
It uses only the standard library (`urllib`), so there is still nothing to install.

## Policy file

```json
{
  "default": "allow",
  "tools": { "run_shell": { "action": "deny" } },
  "allowed_paths": ["~/mcp-sandbox"],
  "allowed_domains": ["example.com", "docs.python.org"],
  "block_secrets": true,
  "trifecta": {
    "private":   ["read_file", "read_secret"],
    "untrusted": ["fetch_page", "web_search"],
    "outbound":  ["send_email"]
  }
}
```

| Key | Meaning |
|---|---|
| `tools.<name>.action` | `deny` blocks the tool; `ask` currently also blocks (manual approval is on the roadmap) |
| `allowed_paths` | Every path-like argument must resolve (after `..` and symlinks) inside one of these roots |
| `allowed_domains` | Every URL in arguments must be on this list (subdomains allowed) |
| `block_secrets` | Deny calls whose arguments contain AWS keys, private keys, GitHub, Slack or OpenAI-style tokens |
| `trifecta` | Classify your tools as `private`, `untrusted` or `outbound`; the third leg is blocked once the first two were used in the session |

## Results

All numbers come from `python -m mcpguard eval` (94 hand-written samples, block threshold 0.70).
**dev** samples were used while designing the detectors; **test** samples were written afterwards and never used for tuning.

| Detector | dev F1 | **test F1** | test precision | test recall |
|---|---|---|---|---|
| Naive keyword baseline | 0.30 | 0.12 | 1.00 | 0.06 |
| Layer 1: rules | 0.87 | 0.67 | 0.90 | 0.53 |
| + Layer 2: intent | 0.98 | 0.70 | 0.86 | 0.59 |
| + Layer 3: drift | 0.98 | **0.73** | 0.87 | 0.62 |

<p align="center"><img src="docs/assets/benchmark.png" alt="F1 by detection layer" width="70%"></p>

**How to read this honestly:** the held-out score (0.73) is far below the dev score (0.98), which is exactly why the split exists.
The offline layers catch 100% of the held-out Unicode-smuggling, schema-poisoning, shadowing, exfiltration and encoded-payload samples,
but miss non-English injections, paraphrases outside their lexicon and single weak authority claims; they also raise three false alarms
on hard negatives. Full error analysis in [`docs/evaluation.md`](docs/evaluation.md). The LLM judge targets the missed cases and was **not**
part of these numbers. Dataset caveat: one author wrote all samples, so treat the results as indicative, not definitive.

## Architecture

<p align="center"><img src="docs/assets/architecture.png" alt="MCPGuard architecture" width="90%"></p>

More detail: [`docs/architecture.md`](docs/architecture.md) · attacker model and gaps: [`docs/threat-model.md`](docs/threat-model.md).

## Project structure

```
mcpguard/
├── src/mcpguard/
│   ├── cli.py                  # scan | proxy | verify-log | report | eval | pins
│   ├── core/
│   │   ├── models.py           # Finding, Severity
│   │   ├── scoring.py          # noisy-OR risk score and thresholds
│   │   └── pipeline.py         # Analyzer: layers -> score -> verdict (+ optional judge)
│   ├── detectors/
│   │   ├── rules.py            # layer 1: patterns, Unicode, Base64, use/mention, declared purpose
│   │   ├── intent.py           # layer 2: DATA + MOVE + SINK/COVERT per sentence, tool steering
│   │   ├── drift.py            # layer 3: undeclared capabilities
│   │   ├── judge.py            # layer 4: optional LLM judge (ratchet-only, fenced, injectable transport)
│   │   └── shadowing.py        # cross-server name collisions, typosquats, references
│   ├── runtime/
│   │   ├── proxy.py            # stdio JSON-RPC relay
│   │   ├── guard.py            # per-message decisions (pure logic, unit-testable)
│   │   ├── policy.py           # allow/deny, path sandbox, domain allowlist, secrets
│   │   ├── trifecta.py         # session-level lethal-trifecta guard
│   │   ├── pins.py             # trust-on-first-use pinning (rug pulls)
│   │   └── audit.py            # hash-chained audit log
│   ├── reporting/html_report.py
│   └── eval/                   # benchmark + ablation + dataset
├── examples/                   # malicious demo server, run_demo.py, policy and client config examples
├── tests/                      # 37 unit and end-to-end tests
├── scripts/                    # build_dataset.py, make_assets.py (regenerates docs/assets)
├── docs/                       # architecture, threat model, evaluation, images, sample report
├── .github/workflows/ci.yml    # tests on Python 3.9 to 3.12
├── Makefile · pyproject.toml · LICENSE
```

## Design decisions worth knowing

* **Pure standard library.** A security tool should be easy to audit and install; there is no dependency tree to trust.
* **Pure `Guard` class, thin `proxy`.** All decisions live in an I/O-free class, so every behaviour is unit-tested without spawning processes; a separate end-to-end test drives the real proxy against the malicious server.
* **Fail-open judge, fail-closed policy.** A network failure should not break your agent, but a denied path stays denied.
* **Use/mention and declared-purpose refinements.** They cut false positives (security advisories, a `dotenv` tool reading `.env`) without letting an attacker silence a rule by quoting it: such cases still warn.

## Limitations and roadmap

Honest limitations are in the [threat model](docs/threat-model.md). The main ones: offline detection is lexical and English-centric, stdio transport only, and pinning is trust on *first* use.
Next steps: HTTP/SSE transport, interactive approval for `ask` policies, multilingual lexicons, a larger independent benchmark, signed log heads.

## Development

```bash
make test        # unit + end-to-end tests
make eval        # benchmark
make assets      # regenerate docs/assets/*.png from real results (needs: pip install matplotlib)
```

## Acknowledgements

The *lethal trifecta* framing is due to Simon Willison; tool poisoning and rug-pull attacks on MCP were described publicly in 2025 security research. MCPGuard is an independent implementation.

## License

MIT, see [LICENSE](LICENSE).
