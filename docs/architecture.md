# Architecture

MCPGuard is a **stdio proxy**. Your MCP client launches `mcpguard proxy -- <real server command>` instead of the
server itself; MCPGuard starts the real server as a child process and relays newline-delimited JSON-RPC in both
directions, inspecting only three kinds of messages.

![architecture](assets/architecture.png)

| Direction | Message | What happens |
|---|---|---|
| server -> client | `tools/list` response | Every tool is analysed (name, description, **whole** input schema) and compared with its pinned hash. Tools whose risk score reaches the block threshold, or whose definition changed since first use, are removed from the list the agent sees. |
| client -> server | `tools/call` request | Policy (denied tools, path sandbox, domain allowlist, secrets in arguments) and the lethal-trifecta guard are evaluated. A denied call is answered by the proxy itself and never reaches the server. |
| server -> client | `tools/call` response | The text is analysed as untrusted content. High-risk results are replaced by a withheld notice, and the session's trifecta state is updated. |

Everything else is forwarded untouched. Every decision is appended to a hash-chained audit log.

## Analysis pipeline

```
tool definition / tool result
        |
   layer 1 rules   -> findings (weights)        explainable regex + Unicode + Base64
   layer 2 intent  -> findings (weights)        DATA + MOVE + SINK / COVERT co-occurrence per sentence
   layer 3 drift   -> findings (weights)        capabilities requested but never declared
   layer 4 judge   -> optional, ratchet-only    LLM; can raise a score, never lower it
        |
   de-duplicate per rule  ->  noisy-OR  score = 1 - prod(1 - w_i)  ->  ok / warn (>=0.30) / block (>=0.70)
```

**Why noisy-OR?** Evidence is combined probabilistically instead of "any HIGH rule blocks". One weak signal
(0.35) only warns, three weak independent signals (1 - 0.65^3 = 0.73) block, and repeating the same pattern in
ten schema fields counts once.

## Session state: the lethal-trifecta guard

`Trifecta` keeps two booleans per session (`private`, `untrusted`). A result from a tool listed as private, or
containing a known secret format, sets `private`. A result from an untrusted-source tool, or any result the
analyzer rated warn/block, sets `untrusted`. A call to an `outbound` tool while both are set is denied.
It is a structural defence: it does not need to recognise the injection, only to notice that the dangerous
combination of capabilities is now present.

## Pinning (rug pulls)

`PinStore` stores `sha256(name, description, inputSchema)` per `server::tool` on first sight
(trust on first use). A later mismatch is a `rug_pull` finding (weight 0.80), so the tool is quarantined until
you re-approve it: `mcpguard pins approve --server NAME --tools new_tools.json`.

## Audit log

Each JSONL entry contains `prev` (hash of the previous entry) and `hash = sha256(prev + canonical_json(entry))`.
Editing, reordering or deleting any line breaks the chain, and `verify-log` reports the first broken line.
This proves integrity of the log, not authenticity of its writer. See the threat model.
