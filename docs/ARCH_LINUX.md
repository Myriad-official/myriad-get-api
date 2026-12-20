# MYRIAD — GET API · Arch Linux install & operation

Local-first. No Docker, no paid AI APIs, no cloud required. Python ≥ 3.11.

## 1. System packages

```bash
sudo pacman -Syu
sudo pacman -S python python-pip git   # base tools (usually present)
# Optional but recommended:
sudo pacman -S mitmproxy               # traffic capture (or pip install mitmproxy)
paru -S python-playwright              # Playwright python bindings (AUR)
# …or pip inside the venv (below) — both work.
```

Playwright's Chromium needs system libraries; either use the AUR package
(which builds against Arch libs) or:

```bash
pip install playwright
playwright install chromium            # may need: sudo pacman -S chromium
```

## 2. Python environment (venv, recommended)

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -U pip
pip install -r requirements.txt        # FastAPI, uvicorn, pydantic, httpx, python-multipart
# Full features:
pip install playwright mitmproxy
playwright install chromium
pip install -e .                       # optional: provides `myriad` + `myriad-mcp` commands
```

Or one-shot from PyPI-style extras: `pip install ".[browser,traffic]"`.

## 3. Run the backend (FastAPI, SQLite)

```bash
cd backend && source .venv/bin/activate
export MYRIAD_DB=data/myriad.db        # persistent SQLite (default)
uvicorn myriad_engine.app:app --host 127.0.0.1 --port 8731
# Swagger UI: http://127.0.0.1:8731/docs   ·   Health: /health
```

Or via CLI: `myriad serve`.

## 4. Frontend

Either open the Freecode preview (browser mode works standalone), or serve the
static frontend locally:

```bash
python -m http.server 8000 --directory public   # http://127.0.0.1:8000
```

Then open the **Backend** tab, set `http://127.0.0.1:8731`, *Check connection*,
and use *Sync/Push* to move investigations between browser and backend DB.
All Phase-1 features (Explorer, Lab, generators) also work with no backend.

## 5. MCP server (for Claude / Cursor / any MCP client)

Persistent, stdio, stdlib-only server sharing the same SQLite DB:

```json
{ "mcpServers": { "myriad": {
  "command": "/path/to/backend/.venv/bin/python",
  "args": ["-m", "myriad_mcp"],
  "cwd": "/path/to/backend",
  "env": { "MYRIAD_DB": "data/myriad.db" } } } }
```

Tools: `myriad_health`, `myriad_list_investigations`, `myriad_get_investigation`,
`myriad_import_data`, `myriad_investigate_website`, `myriad_analyze_repository`,
`myriad_analyze_agent`, `myriad_export`, `myriad_generate_code`,
`myriad_send_request`, `myriad_mitm_status/start/stop/import`, `myriad_ask_ai`.
Active tools require `authorized: true`.

Phase 3/4 tools bring the total to **40**: `myriad_universal_investigate`,
`myriad_get_graph`, `myriad_search_evidence`, `myriad_ask_assistant`,
`myriad_suggest_experiments`, `myriad_compare_investigations`,
`myriad_analyze_agent_v2`, `myriad_run_plugin`, `myriad_schema_drift`,
`myriad_reproducibility`, `myriad_autonomous_plan`, `myriad_autonomous_execute`,
`myriad_autonomous_resume`, `myriad_autonomous_cancel`,
`myriad_autonomous_approve`, `myriad_list_runs`, `myriad_get_behavior`,
`myriad_get_relationships`, `myriad_get_report`, `myriad_reconstruct_sdk`,
`myriad_agent_reconstruction_lab`, `myriad_memory_remember`,
`myriad_memory_recall`, `myriad_memory_absorb`, `myriad_monitoring_compare`.
Approval-gated tasks stay `needs_approval` until `myriad_autonomous_approve` is called explicitly.

## 6. CLI

```bash
myriad health
myriad import capture.har --title "Shop API" --authorize
myriad website https://your-authorized-site.example --authorize --pages 3
myriad repo https://github.com/owner/repo        # public clone, temp dir
myriad list                                       # persisted investigations
myriad export <id> openapi -o openapi.json
myriad code <id> Python --path /api/v2/products
myriad mitm start --port 8080                     # own-device capture only

# Phase 4 — autonomous engine
myriad run --type api --title "Shop API" --data-file capture.har --authorize --execute
myriad run --type website --target https://your-authorized-site.example --authorize --execute
myriad run --type repository --path ~/code/my-sdk --execute
myriad runs                                       # checkpointed runs (data/runs/*.json)
myriad resume <run_id>                            # continues; completed tasks are not re-run
myriad cancel <run_id>
myriad approve <run_id> <task_id>                 # approve a gate; --reject skips the task
myriad behavior <id>                              # deep behavioural analysis
myriad relationships <id>                         # labelled API relationship graph
myriad report <id> -o report.md                   # evidence-linked report
myriad sdk <id> --langs python,typescript,go -o sdk-out/
myriad agent-lab <id>                             # verified-capability Agent Reconstruction Lab
myriad memory absorb <project> <id>
myriad memory recall <project>
myriad memory remember <project> <key> --value '"note"'
myriad memory forget <project> <key>
myriad monitor <id-before> <id-after>             # opt-in change diff

# Phase 5 — compatibility & reconstruction engine
myriad contracts <id>                             # verified behavioral contracts
myriad compat <id> -o compat-out/                 # fixture-backed impl + validation + scores
myriad workflows <id> --diagram                   # workflows + Mermaid diagrams + test plan
myriad diff <a> <b>                               # six-dimension differential report
myriad fixtures <id>                              # offline fixture replay (regression)
myriad fixtures <id> --live --base-url URL --authorize   # live replay (authorized only)
myriad adapter <id> rest python -o adapter-out/   # 8 kinds × 5 languages
myriad integrate <id> --langs python,typescript -o integration-out/
myriad marketplace validate plugins/example-compat-report
myriad marketplace publish plugins/example-compat-report --author YOU --tags example
myriad marketplace search compat
myriad marketplace install example-compat-report --allow read:supplied-evidence
myriad marketplace run example-compat-report --id <investigation_id> --allow read:supplied-evidence
myriad marketplace list
myriad marketplace remove example-compat-report
```

## 7. mitmproxy capture workflow (your own devices/accounts only)

```bash
myriad mitm start                                # writes data/capture.mitm
# Proxy your browser/device → 127.0.0.1:8080, install CA from http://mitm.it there,
# browse your authorized target, then:
myriad mitm stop
# Import flows → investigation (API: POST /mitm/import-flows, or MCP myriad_mitm_import)
```

Alternatively export HAR from mitmdump/mitmweb and `myriad import file.har --authorize`.

## 8. Optional AI provider (any OpenAI-compatible endpoint)

```bash
export MYRIAD_AI_BASE_URL=http://127.0.0.1:11434/v1   # e.g. Ollama local
export MYRIAD_AI_API_KEY=...                          # blank ok for local
export MYRIAD_AI_MODEL=llama3.1
```
Core analysis never requires AI; when unset, `ask_ai` returns setup instructions.

## 9. Tests & example

```bash
cd backend && pip install pytest
MYRIAD_DB=:memory: python -m pytest tests -q     # 71 tests: engine, API, MCP protocol, Phases 3–5
# Try the full demo: import the labelled synthetic HAR (tests/test_engine.py DEMO_HAR)
# or in the web UI: Investigate → Load labelled demo HAR.
```

## 10. Phase 3 — Universal Software Intelligence

One engine (`myriad_engine/universal.py`) now coordinates every target type —
api, website, repository, agent, mcp-server, protocol, browser-extension,
mobile-traffic, desktop-traffic — returning one consistent envelope:
endpoints + labelled evidence + graph + artifacts. Traffic/protocol/extension
modules parse the artifacts you actually supply (HAR, mitm flows, JSON-RPC/WS
logs, unpacked extension dirs) and say "needs evidence" honestly when absent.

```bash
myriad investigate --type protocol --data-file rpc.log --authorize
myriad investigate --type browser-extension --path ~/my-extension
myriad investigate --type repository --path ~/code/my-sdk
myriad graph <id>          # evidence-labelled nodes/edges (JSON)
myriad ask "How is authentication handled?" --id <id>
myriad compare <id-a> <id-b>
myriad drift <id-a> <id-b> # schema drift
myriad repro <id>          # reproducibility fingerprints
myriad plugins             # list validated plugins (backend/plugins/)
```

- **AST repo analysis** (`repolyze.py`): Python `ast` (imports, defs, route
  decorators, DB/auth calls, env config) + JS/TS tokenizer fallback; call &
  dependency graphs, route→handler→DB/auth relations, config keys, security
  review flags (pattern-based, labelled Inferred).
- **Agent intelligence v2** (`agents2.py`): detects Hermes / Claude / OpenAI /
  MCP / framework configs, tool registries, skills, workflows, providers —
  and generates MCP/OpenAI/Claude adapters **only from declared tools**.
- **Assistant** (`assistant.py`): grounded Q&A with citations, evidence search,
  gap-driven experiment suggestions, implementation plans, incomplete-findings
  — deterministic core, optional LLM enrichment, no paid API required.
- **Plugins** (`plugins.py` + `backend/plugins/example-har-tools/`): manifest
  validation, permission allowlist, isolated subprocess execution with timeouts.
- **Testing** (`testing.py`): regression suites from observed endpoints,
  authorized execution, schema-drift + endpoint-diff, reproducibility manifest.
- **MCP**: 10 new tools (`myriad_universal_investigate`, `myriad_get_graph`,
  `myriad_search_evidence`, `myriad_ask_assistant`, `myriad_suggest_experiments`,
  `myriad_compare_investigations`, `myriad_analyze_agent_v2`, `myriad_run_plugin`,
  `myriad_schema_drift`, `myriad_reproducibility`).
- **Tests:** `MYRIAD_DB=:memory: python -m pytest tests -q` → 32 passing
  (Phase 1/2 regresssion + Phase 3: universal targets, AST fixtures in
  `backend/tests/fixtures/`, adapters, graph labelling, assistant grounding,
  plugin permission gates).

## 11. Phase 4 — Autonomous Evidence-Driven Engine

All Phase 4 modules are deterministic and local-first (no AI provider, Docker
or paid API required); AI providers remain optional enrichment only.

- **Orchestrator** (`orchestrator.py`): `plan` decomposes a target into a task
  DAG (`multiagent.plan_tasks`), each task owned by one of seven specialist
  investigators (API, Website, Repository, Agent, Protocol, Documentation,
  Verification). Runs are checkpointed to `MYRIAD_RUNS_DIR` (default
  `data/runs/<run_id>.json`) after every state change. `execute` runs tasks in
  dependency order with per-task retries (`max_retries`) and limits
  (`limits.max_tasks`, `limits.timeout_s`); a task is only marked `completed`
  when the specialist returned real output — never on failure or skip.
  `resume` continues from the checkpoint without re-running completed tasks and
  requeues tasks interrupted mid-flight; `cancel` is final (resuming a cancelled
  run is a no-op); `approve`/reject only applies to approval-gated tasks.

- **Approval gates**: task kinds in `APPROVAL_REQUIRED`
  (`active-probe`, `form-submit`, `request-send`, `website-interact`) stop at
  `needs_approval` and are never auto-run. A run whose only remaining tasks are
  gated reports status `awaiting_approval`. After explicit approval, the only
  active action MYRIAD performs is a **read-only HTTP HEAD probe** of discovered
  form action URLs (`siteintel.probe_form_actions`); it never submits form
  fields or changes state. Unapproved execution of an active task raises
  `PermissionError`.

- **Website structure intelligence** (`siteintel.py` + `website.py`): parses
  robots.txt / sitemap.xml, page HTML (`<form>` fields and whether they are
  state-changing, navigation links, client-side route hints, inline endpoint
  paths) and labels page→endpoint relations. Website investigation now stores
  `artifacts.site_intel` and `artifacts.sitemap` and emits form/sitemap evidence.

- **Behavioural analysis & relationships** (`behavior.py`): parameter variants
  across observations of the same path template, status/auth/pagination
  differences, error patterns, shared parameters, auth mechanisms, and
  response→request chains (an id in one response reappearing in a later
  request). `relationship_graph` produces labelled nodes/edges
  (`shares_parameter`, `pagination_chain`, `auth_dependency`, `common_schema`,
  `parent_child_path`, `version_variant`, `response_to_request`,
  `references_resource`). Every finding/edge carries a label and refs.

- **SDK Reconstruction Engine** (`sdk_recon.py`): generates Python, TypeScript
  and Go clients from Observed/Inferred endpoints only. `Unverified` endpoints
  are excluded and listed in `excluded` unless `include_unverified=true` is
  passed explicitly (then marked in the generated code). Captured credentials
  are never embedded — the clients read tokens from environment variables. The
  generated Python client is executed offline against a stub transport
  (`validate_python_fixtures`) and each request builder must reproduce the
  captured method/path; validation results are returned with the SDK.
  `build_agent_lab` reports only declared tool capabilities (`Observed`),
  generated adapters, and an explicit `non_claims` list (no claims about
  proprietary internals).

- **Investigation memory** (`memory.py`): project-scoped persistent facts
  (`absorb_investigation`, `remember`, `recall`, `forget`), failure records and
  open questions. Re-absorbing a newer investigation labels stale facts as
  invalidated (`Inferred`) instead of silently dropping them.

- **Monitoring**: `compare_snapshot(a, b)` / `POST /monitoring/compare` diffs
  two investigations of the same project (added/removed endpoints, schema,
  status and auth changes) with a reproducible fingerprint. It is opt-in and
  only compares evidence you already captured — absence is "not in evidence",
  not proof of removal.

- **Reports** (`reports.py`): 14-section Markdown + structured JSON report with
  Observed / Inferred / Hypothesized / Unverified findings, endpoint inventory,
  behavioural analysis, relationships, auth/pagination/errors, architecture,
  artifacts, limitations (honest gaps), reproduction fingerprints, and an
  appendix with the autonomous run transcript. Secrets are redacted.

HTTP routes (prefix on `http://127.0.0.1:8731`): `GET /autonomous/specialists`,
`POST /autonomous/plan`, `GET /autonomous/runs`, `GET /autonomous/runs/{id}`,
`POST /autonomous/runs/{id}/execute|resume|cancel|approve`,
`GET /investigations/{id}/behavior|relationships|report|report/markdown|agent-lab`,
`POST /investigations/{id}/sdk/reconstruct`, `POST /memory/remember`,
`GET /memory/{project}`, `DELETE /memory/{project}/{key}`,
`POST /memory/{project}/absorb/{inv_id}`, `POST /memory/{project}/question`,
`POST /memory/{project}/resolve-question`, `POST /monitoring/compare`.
In the web UI use the **Autonomous** tab (plan, execute, resume, cancel,
approval gates, load runs, and artefact buttons for the current investigation).

**Tests:** `MYRIAD_DB=:memory: python -m pytest tests -q` → **55 passing** at the end of Phase 4 (71 now — see §12)
(32 from Phases 1–3 + 23 Phase 4 tests covering orchestrator execution,
authorization, approval gates, cancel/resume/checkpoint, retries, limits,
behavioural analysis, relationship graph, sitemap/HTML/form parsing, HEAD-only
probe, SDK reconstruction + fixture validation + broken-builder detection,
Agent Reconstruction Lab, memory invalidation, monitoring diff, report
structure, API routes and all 40 MCP tools). Website tests use injected fake
crawlers/fetchers (offline); the real Playwright/mitmproxy paths still need a
machine with those extras installed.

## 12. Phase 5 — Universal Compatibility & Reconstruction Engine

Modules in `backend/myriad_engine/`:

- `difftest.py` — fixtures built from verified evidence only (secret values redacted), offline replay against any handler, live replay only with `authorized=True` and never with captured credentials, six comparison dimensions (request incl. query key/value changes, response, schema, error behaviour, header names only, auth config), `differential_compare` with reproducible fingerprint.
- `compat.py` — `build_contracts` (HTTP operations with request/response contracts, state dependencies from workflows; TOOL/WS listed as unsupported; unverified endpoints as unknown), `generate_compatible_implementation` (`compat_impl.py` + independent `test_compat_impl.py` + README; recorded operations replay captured snapshots, unknown operations return `501 not_implemented`), `validate_implementation_against_fixtures` (offline replay + subprocess run of the generated tests + 501 check — a broken always-200 implementation fails), `score_compatibility` (six separate dimensions; `score: null` when unobservable; `aggregate: null`).
- `workflows.py` — request sequences, resource lifecycles, pagination, auth-dependent and agent-tool workflows, each with a Mermaid diagram, state dependencies, gaps (missing CRUD operations, hypothesized next-page calls, tool ordering) and an aggregated executable test plan.
- `adapters.py` — interface detection and adapter generation for REST, GraphQL, JSON-RPC, WebSocket, MCP server, agent tools, SDK and webhook interfaces × Python, TypeScript, JavaScript, Go, Rust. Python adapters are executed offline against a recording transport; JavaScript adapters are syntax-checked with `node --check` when node exists; TypeScript, Go and Rust files are emitted but not compiled. Zero-operation adapters report their limitations instead of padding.
- `integration.py` — full integration package: Python SDK, TypeScript/JavaScript SDK, MCP server, agent-tool adapters, CLI with `--dry-run`, webhook client, `docs/API.md`, `docs/openapi.json`, `fixtures.json`, `examples/`, `pyproject.toml`, `package.json`, `LICENSE` (MIT), `INSTALL.md`, and `tests/test_generated.py`, which runs in a subprocess temp dir during validation. `write_integration` rejects absolute or `..` paths.
- `marketplace.py` — local catalog + installed store under `MYRIAD_MARKETPLACE_DIR` (default `data/marketplace`). Publish copies files only; install verifies manifest, checksum, version compatibility (`>=,>,<=,<,==,^,~` constraints) and explicit permission grants; symlinks/traversal are rejected; checksums are re-verified before running through the isolated subprocess runner. See [PLUGIN_MARKETPLACE.md](PLUGIN_MARKETPLACE.md).

New API routes: `GET /investigations/{id}/contracts`, `POST /investigations/{id}/compat/implementation`, `GET /investigations/{id}/workflows`, `GET /investigations/{id}/fixtures`, `POST /investigations/{id}/fixtures/replay` (live without `authorized: true` → 403), `POST /differential/compare`, `GET /investigations/{id}/interfaces`, `POST /investigations/{id}/adapter`, `POST /investigations/{id}/integration`, `GET /marketplace`, `GET /marketplace/search`, `GET /marketplace/installed`, `POST /marketplace/validate`, `POST /marketplace/publish`, `POST /marketplace/install`, `POST /marketplace/run`, `DELETE /marketplace/{name}`.
MCP server: 17 new tools (57 total) — `myriad_get_contracts`, `myriad_generate_compat_implementation`, `myriad_validate_compat_implementation`, `myriad_compat_score`, `myriad_detect_interfaces`, `myriad_generate_adapter`, `myriad_export_adapter`, `myriad_reconstruct_workflows`, `myriad_fixture_replay`, `myriad_compat_compare`, `myriad_build_integration`, `myriad_marketplace_search`, `myriad_marketplace_validate`, `myriad_marketplace_publish`, `myriad_marketplace_install`, `myriad_marketplace_uninstall`, `myriad_marketplace_list_installed`.
Web UI: **Compatibility** tab (generate + validate implementation, download files, separate scores, workflows, differential compare + JSON export, offline/live fixture replay with authorization checkbox, adapter generator, integration package builder) and a **Plugin Marketplace** card in the Plugins tab. The Compatibility tab requires the local Python backend; in the static preview its buttons report "Backend unreachable or not configured" instead of failing silently.

Example plugin: `backend/plugins/example-compat-report/` (permission `read:supplied-evidence`), an evidence-count summary that never claims compatibility.

**Tests:** `MYRIAD_DB=:memory: python -m pytest tests -q` → **71 passing** (55 from Phases 1–4 + 16 Phase 5 tests covering fixtures/offline replay, live authorization + no credential replay, differential dimensions + fingerprint, contracts unsupported/unknown, honest generated implementation + validation + broken-impl detection, separate/null scores, workflows + diagrams + test plans, interface detection + full 8×5 adapter matrix, Python adapter validation + webhook HMAC, integration package + independent generated tests, marketplace publish/install/checksum/tamper/permissions/version-compat/symlink checks, and API/MCP/CLI wiring).

**Limits (verified vs unverified):** Python adapters and generated integration tests are executed for real (offline); JavaScript is only syntax-checked when `node` is installed in the backend environment; TypeScript, Go and Rust adapters are generated but not compiled by MYRIAD; live replay is exercised in tests through a fake HTTP client, not a real network target; the browser preview cannot exercise backend-backed Compatibility buttons without the local backend running.

## Safety

Only investigate systems you own or are explicitly authorized to assess.
Secrets are redacted by default in every store/export. MYRIAD never implements
credential theft, auth bypass, or unauthorized access.
