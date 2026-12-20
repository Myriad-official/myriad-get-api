# Backend architecture

## One engine, four surfaces

`backend/myriad_engine/engine.py` is the single source of truth for investigation
semantics (a faithful Python port of the browser engine in `public/custom.js`):

- `parse_import` — HAR · OpenAPI · agent/MCP JSON · URL/route lists · file lists
- redaction, `{id}` path normalisation, JSON schema inference
- auth / pagination / GraphQL / error-signal detection
- `merge_endpoints` — grouping by `METHOD host/path`

Surfaces built on it: **FastAPI** (`app.py`, `/docs`), **MCP server**
(`myriad_mcp`, stdio JSON-RPC), **CLI** (`myriad_engine.cli`), **Python SDK**
(`backend/sdk/myriad_client.py`), and the **browser frontend** (same semantics,
plus bidirectional sync via the Backend tab).

## Modules

| Module | Role |
|---|---|
| `store.py` | SQLite (stdlib `sqlite3`): investigations + request history |
| `exports.py` | OpenAPI / Postman / Markdown / HAR (round-trippable) |
| `codegen.py` | TypeScript, JavaScript, Python, Go, Rust, Java, PHP, C#, MCP adapter |
| `website.py` | Playwright capture (headless Chromium) → engine; honest error if unavailable |
| `mitm.py` | mitmproxy flow-file → HAR conversion; owned `mitmdump` subprocess manager |
| `github.py` | GitHub/git clone (temp dir) + local path analysis: languages, manifests, deps, routes, signals |
| `agents.py` | Deterministic agent/MCP config analysis: tools, servers, transports, providers, compatibility |
| `ai.py` | Optional OpenAI-compatible explain layer (off unless configured) |

## Evidence discipline

`Observed` = seen in supplied evidence. `Inferred` = pattern-derived (normalised
paths, schemas, repo signals). `Hypothesized`/`Unverified` are reserved labels —
the engine never emits them silently and never fabricates endpoints. The optional
AI layer is instructed to only use supplied evidence and to label claims.

## Authorization gates

Active operations (website crawl, request send, mitm start) require an explicit
`authorized=true` / `--authorize` in every surface. Imports require confirming
authorization too. Redaction happens before storage in all paths.
