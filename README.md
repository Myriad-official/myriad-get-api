# MYRIAD — GET API

**Universal Reverse Engineering & Intelligence Engine** — evidence-first investigation of websites, APIs, AI agents/MCP servers, repositories and protocols you own or are authorized to inspect.

Every conclusion is labelled **Observed · Inferred · Hypothesized · Unverified**. Secrets are redacted by default. MYRIAD never invents endpoints.

## Two ways to run it (same engine)

### A) Browser app (Phase 1, zero install)
Open `public/` — import HAR files, OpenAPI JSON, agent/MCP configs, URL lists or repo file lists; explore endpoints, test requests, generate clients in 8 languages + MCP adapters, export OpenAPI/Postman/Markdown. Everything runs locally in your browser.

### B) Local Python platform (Phases 2–5)
Persistent FastAPI backend + SQLite, Playwright website investigation, mitmproxy capture, a persistent MCP server (57 tools) for external AI agents, GitHub/local repo analysis with AST call/dependency graphs, framework-aware agent/MCP analysis with adapter generation, an evidence-grounded AI assistant, an investigation graph, a plugin SDK with isolated execution, and a testing lab (regression suites, schema drift, reproducibility).

**Phase 4 — Autonomous Engine** sits on top of the same engine: a task-DAG orchestrator with JSON checkpoints, resume, retries, limits, cancellation and mandatory human approval gates for state-changing tasks; deep behavioural analysis and API relationship discovery; autonomous website structure investigation (sitemap, navigation, forms, client routes) that never submits forms; an SDK Reconstruction Engine (Python/TypeScript/Go) whose generated client is validated offline against captured evidence; an Agent Reconstruction Lab limited to verified declared capabilities; project-scoped persistent investigation memory with invalidation; opt-in change monitoring; and evidence-linked professional reports. Everything runs deterministically without an AI provider, Docker or paid APIs.

**Phase 5 — Universal Compatibility & Reconstruction Engine**: builds explicit behavioral contracts from verified evidence and generates a **fixture-backed compatible implementation** (reproduces recorded responses, returns `501 not_implemented` for everything else — it is not a reimplementation and full compatibility is never claimed) with independent generated tests; validates any candidate implementation (including deliberately broken ones, which correctly fail) against recorded fixtures offline; reconstructs **workflows** (request sequences, resource lifecycles, pagination, auth-dependent and agent-tool workflows) as diagrams + executable test plans, listing missing operations as gaps rather than assuming them; a **differential testing engine** compares two investigations across request, response, schema, error, header-name and auth dimensions (header values are never compared) with reproducible fingerprints; **compatibility scores are reported per dimension** (endpoint coverage, schema, response, error, workflow, auth config) with verified/inferred/unsupported/unknown counts, `null` when unobservable, and **never combined** into one aggregate; a **universal adapter generator** covers REST, GraphQL, JSON-RPC, WebSocket, MCP servers, agent tools, SDKs and webhooks × Python, TypeScript, JavaScript, Go, Rust; a **universal integration builder** emits SDKs, MCP server, agent tool adapters, CLI (with dry-run), webhook client, API docs/OpenAPI, fixtures, license, install instructions and a self-contained generated test suite that is executed in a subprocess before the package is returned; a **local-first plugin marketplace** (validate, publish, search, install with explicit permission grants + checksum + version compatibility, run only in the isolated subprocess runner, remove) with an example plugin and contributing guide in [docs/PLUGIN_MARKETPLACE.md](docs/PLUGIN_MARKETPLACE.md). Live fixture replay requires explicit authorization and never replays captured credentials.

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt          # + playwright mitmproxy for full features
uvicorn myriad_engine.app:app --host 127.0.0.1 --port 8731   # API docs at /docs
python -m myriad_mcp                     # MCP server (stdio) for Claude/Cursor/…
python -m myriad_engine.cli --help       # CLI
```

Full guide (Arch Linux first): **[docs/ARCH_LINUX.md](docs/ARCH_LINUX.md)** · Backend architecture: [docs/BACKEND.md](docs/BACKEND.md)

## Repository layout

```
public/                 Browser frontend (Phase 1) + Backend/Graph/Evidence/AI Chat/Plugins/Testing/Autonomous/Compatibility tabs (Phases 2–5)
backend/
  myriad_engine/        Shared engine: parsing, redaction, schema inference,
                        exports, codegen, store, universal coordinator,
                        repolyze (AST), agents2, graph, assistant, plugins,
                        testing, agents, github, website, mitm, ai, FastAPI app, CLI
                        Phase 4: orchestrator, multiagent, behavior, siteintel,
                        sdk_recon, memory, reports
                        Phase 5: difftest, compat, workflows, adapters,
                        integration, marketplace
  myriad_mcp/           Persistent MCP server (stdio, 57 tools)
  plugins/              Plugin SDK examples (example-har-tools, example-compat-report)
  sdk/myriad_client.py  Python SDK
  tests/                71 end-to-end tests (engine · API · MCP · Phases 3–5)
docs/                   ARCH_LINUX.md, BACKEND.md, PLUGIN_MARKETPLACE.md
```

## Ethics

Owned systems, authorized assessments, public interfaces, and traffic you captured yourself only. Active crawling/sending requires explicit authorization flags in every interface (web, API, MCP, CLI).
