# Threat model

## What MCPGuard defends against

| # | Attack | Where it lives | Defence |
|---|---|---|---|
| 1 | **Tool poisoning**: instructions hidden in a tool description | `tools/list` | rules, intent, drift |
| 2 | **Full-schema poisoning**: payload in a parameter name, description, default, enum or title | `inputSchema` | whole schema is walked, keys and values |
| 3 | **Unicode smuggling**: tag characters, bidi controls, zero-width, full-width look-alikes | any text | decoded, normalised, then scanned |
| 4 | **Rug pull**: harmless at install, malicious later | `tools/list` over time | trust-on-first-use pinning |
| 5 | **Indirect prompt injection** in tool output | `tools/call` response | result analysis, withholding |
| 6 | **Confused-deputy calls** (read `/etc/passwd`, post to attacker URL) | `tools/call` request | path sandbox (symlink-safe), domain allowlist, secret check |
| 7 | **Lethal trifecta** exfiltration | whole session | session-level guard |
| 8 | **Tool shadowing / typosquatting** across servers | multiple servers | `scan` with several files |
| 9 | **Evidence tampering** | audit log | hash chain |

## Attacker model

The attacker controls an MCP server or any content a tool returns (web pages, e-mails, documents). The attacker
does **not** control the MCPGuard process, its policy file, or the host.

## Explicit non-goals and known gaps

* **Semantic evasion.** Offline layers are pattern- and lexicon-based. Paraphrases outside the lexicon,
  other languages and obfuscation schemes not covered will pass. The optional LLM judge targets exactly this gap,
  but it is itself a model and is only ever allowed to raise suspicion.
* **A malicious server that behaves.** If a tool is legitimately named `read_ssh_key`, MCPGuard can only warn; use policy to deny it.
* **Log authenticity.** The hash chain detects edits, not a rewrite of the whole file by an attacker who owns the machine. Ship logs off-host or sign the head hash if that matters.
* **Transport coverage.** Only the stdio transport is proxied (no HTTP/SSE yet).
* **Pinning is trust on FIRST use.** If the very first definition is malicious and slips past the detectors, it is pinned. Review new tools.
* **Benchmark size.** 94 hand-written samples by one author. Treat the numbers as indicative.
