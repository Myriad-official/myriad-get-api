// MYRIAD — GET API · Universal Reverse Engineering & Intelligence Engine
// Evidence-first browser MVP. All analysis runs locally; nothing is sent anywhere except
// requests YOU explicitly send from the Request Lab to targets you own / are authorized to test.

const LS_KEY = "myriad-get-api-v1";

function loadState() {
  try { const s = JSON.parse(localStorage.getItem(LS_KEY)); if (s && Array.isArray(s.investigations)) return s; } catch {}
  return { investigations: [], history: [], activeId: null, activeEndpointId: null, lang: "TypeScript" };
}
function saveState(s) { try { localStorage.setItem(LS_KEY, JSON.stringify(s)); } catch (e) { /* quota */ } }
let S = loadState();

function redactText(t) {
  if (!t) return "";
  return String(t)
    .replace(/(Authorization\s*[:=]\s*)(Bearer|Basic)?\s*[^\s,;"]+/gi, "$1[REDACTED]")
    .replace(/((?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret|cookie)\b\s*[:=]\s*)[^\s,;"]+/gi, "$1[REDACTED]")
    .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+/g, "[REDACTED_JWT]");
}
function redactHeaders(h = {}) {
  const out = {};
  for (const [k, v] of Object.entries(h)) {
    out[k] = /authorization|cookie|api-key|x-api-key|token/i.test(k) ? "[REDACTED]" : redactText(String(v)).slice(0, 300);
  }
  return out;
}
function uid() { return Math.random().toString(36).slice(2, 9) + Date.now().toString(36); }

function inferSchema(v, depth = 0) {
  if (depth > 5) return "…";
  if (v === null) return "null";
  if (Array.isArray(v)) return v.length ? [inferSchema(v[0], depth + 1)] : [];
  if (typeof v === "object") {
    const o = {};
    for (const k of Object.keys(v).slice(0, 40)) o[k] = inferSchema(v[k], depth + 1);
    return o;
  }
  if (typeof v === "string") return /^https?:/.test(v) ? "string (url)" : "string";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  return typeof v;
}
function tryJSON(t) { try { return JSON.parse(t); } catch { return null; } }
function normalizePath(p) {
  return p.replace(/\/(\d+|[0-9a-f]{8}-[0-9a-f-]{27,}|[A-Za-z0-9_-]{20,})(?=\/|$)/gi, "/{id}");
}
function detectAuth(headers = {}, body = "") {
  const ks = Object.keys(headers).map(k => k.toLowerCase());
  const found = [];
  if (ks.includes("authorization")) found.push("Authorization header (value redacted)");
  if (ks.includes("cookie")) found.push("Cookie / session (value redacted)");
  if (ks.some(k => /api-key|x-api-key/.test(k))) found.push("API key header (value redacted)");
  if (/bearer\s+/i.test(body)) found.push("Bearer token in body (redacted)");
  return found;
}
function detectPagination(url = "", body) {
  const u = (url || "").toLowerCase();
  const hits = [];
  if (/[?&](limit|per_page|page_size|take)=/.test(u)) hits.push("limit / page-size parameter");
  if (/[?&](offset|skip)=/.test(u)) hits.push("offset parameter");
  if (/[?&](page)=\d/.test(u)) hits.push("page parameter");
  if (/[?&](cursor|next|after)=/.test(u)) hits.push("cursor parameter");
  const s = JSON.stringify(body || {});
  if (/"next"\s*:/i.test(s) || /"has_more"\s*:/i.test(s) || /"total"\s*:/i.test(s)) hits.push("response links / totals present in body");
  return hits;
}
function epFromRequest({ method = "GET", url = "", reqHeaders = {}, resHeaders = {}, status = null, reqBody = "", resBody = "", source = "Imported" }) {
  let host = "", path = url, query = "";
  try { const u = new URL(url); host = u.host; path = u.pathname; query = u.search ? u.search.slice(1) : ""; } catch {}
  const resJson = tryJSON(String(resBody || ""));
  const reqJson = tryJSON(String(reqBody || ""));
  return {
    id: uid(), method: String(method || "GET").toUpperCase(), url, host, path: normalizePath(path), query,
    status, evidence: "Observed", source,
    reqHeaders: redactHeaders(reqHeaders), resHeaders: redactHeaders(resHeaders),
    reqBody: redactText(reqBody).slice(0, 4000), resBody: redactText(resBody).slice(0, 6000),
    resSchema: resJson !== null ? inferSchema(resJson) : null,
    reqSchema: reqJson !== null ? inferSchema(reqJson) : null,
    auth: detectAuth(reqHeaders, String(reqBody || "")),
    pagination: detectPagination(url, resJson),
    errorSample: status && status >= 400 ? redactText(resBody).slice(0, 600) : "",
    count: 1,
  };
}
function mergeEndpoints(list) {
  const map = new Map();
  for (const e of list) {
    const key = `${e.method} ${e.host}${e.path}`;
    if (map.has(key)) { const m = map.get(key); m.count++; if (!m.resBody && e.resBody) Object.assign(m, e); if (e.status && !m.status) m.status = e.status; }
    else map.set(key, { ...e });
  }
  return [...map.values()];
}
function parseImport(text, kindHint = "") {
  const endpoints = []; const notes = [];
  const trimmed = String(text || "").trim();
  if (!trimmed) return { endpoints, notes: ["No import data supplied."] };
  const json = tryJSON(trimmed);
  // HAR
  if (json?.log?.entries && Array.isArray(json.log.entries)) {
    for (const en of json.log.entries) {
      const r = en.request || {}, resp = en.response || {};
      const rh = {}; (r.headers || []).forEach(h => rh[h.name] = h.value);
      const sh = {}; (resp.headers || []).forEach(h => sh[h.name] = h.value);
      endpoints.push(epFromRequest({
        method: r.method, url: r.url, reqHeaders: rh, resHeaders: sh, status: resp.status,
        reqBody: r.postData?.text || "", resBody: resp.content?.text || "", source: "HAR import",
      }));
    }
    notes.push(`HAR: ${json.log.entries.length} entries parsed.`);
    return { endpoints: mergeEndpoints(endpoints), notes };
  }
  // OpenAPI / Swagger JSON
  if (json?.paths && typeof json.paths === "object") {
    for (const [p, ops] of Object.entries(json.paths)) {
      for (const [m, op] of Object.entries(ops || {})) {
        if (!["get","post","put","patch","delete","head","options"].includes(m.toLowerCase())) continue;
        endpoints.push(epFromRequest({ method: m, url: (json.servers?.[0]?.url || "") + p, resBody: JSON.stringify(op).slice(0, 2000), source: "OpenAPI import" }));
        endpoints[endpoints.length - 1].evidence = "Observed";
        endpoints[endpoints.length - 1].path = normalizePath(p);
      }
    }
    notes.push(`OpenAPI: ${Object.keys(json.paths).length} paths. Title: ${json.info?.title || "—"} v${json.info?.version || "—"}`);
    return { endpoints: mergeEndpoints(endpoints), notes };
  }
  // Agent / MCP config JSON — mine tool names as endpoints (method TOOL)
  const toolNames = [];
  (function walk(v) {
    if (!v || typeof v !== "object") return;
    if (Array.isArray(v.tools)) v.tools.forEach(t => { if (t?.name) toolNames.push(t); });
    if (Array.isArray(v.servers)) v.servers.forEach(s2 => { if (s2?.name) toolNames.push({ name: s2.name, description: s2.description || "MCP server" }); });
    Object.values(v).slice(0, 30).forEach(walk);
  })(json);
  if (toolNames.length) {
    toolNames.slice(0, 60).forEach(t => endpoints.push({
      id: uid(), method: "TOOL", url: "", host: "", path: t.name, query: "", status: null, evidence: "Observed", source: "Agent config import",
      reqHeaders: {}, resHeaders: {}, reqBody: "", resBody: redactText(JSON.stringify(t.inputSchema || t.parameters || t.description || "")).slice(0, 3000),
      resSchema: t.inputSchema ? inferSchema(t.inputSchema) : null, reqSchema: null, auth: [], pagination: [], errorSample: "", count: 1,
    }));
    notes.push(`Agent config: ${toolNames.length} tool/server entr${toolNames.length === 1 ? "y" : "ies"} found.`);
    return { endpoints, notes };
  }
  // Plain text: URLs, curl-ish lines, routes, file lists
  const urlRe = /https?:\/\/[^\s"'<>]+/g;
  const urls = trimmed.match(urlRe) || [];
  urls.slice(0, 200).forEach(u => endpoints.push(epFromRequest({ method: "GET", url: u.replace(/[),.;]+$/, ""), source: "URL list" })));
  const routeRe = /\b(GET|POST|PUT|PATCH|DELETE|WS|WSS)\s+(\/[A-Za-z0-9_\/\-{}:.]+)/g;
  let m; while ((m = routeRe.exec(trimmed)) && endpoints.length < 300) endpoints.push(epFromRequest({ method: m[1], url: m[2], source: "Route list" }));
  if (!urls.length && endpoints.length === 0) {
    // Treat as repository file list / notes
    const lines = trimmed.split(/\n/).map(s => s.trim()).filter(Boolean);
    const exts = {}; lines.forEach(l => { const ext = l.includes(".") ? l.split(".").pop().slice(0, 10) : "(no ext)"; exts[ext] = (exts[ext] || 0) + 1; });
    notes.push(`Parsed as a file / notes list: ${lines.length} lines.`, `Extensions: ${Object.entries(exts).sort((a,b)=>b[1]-a[1]).slice(0,12).map(([k,v])=>`.${k} ×${v}`).join(", ") || "—"}`);
    if (/package\.json|requirements\.txt|pyproject\.toml|go\.mod|cargo\.toml|composer\.json/i.test(trimmed)) notes.push("Manifest file detected — dependency analysis applies (see Repository notes).");
  } else notes.push(`Found ${urls.length} URL(s) and route line(s). Bodies/schemas need HAR or OpenAPI import for full inference.`);
  return { endpoints: mergeEndpoints(endpoints), notes };
}
function repoAnalysis(text) {
  const lines = String(text || "").split(/\n/).map(s => s.trim()).filter(Boolean);
  const langs = {}; const frameworks = [];
  const hints = [["fastapi","FastAPI"],["flask","Flask"],["django","Django"],["express","Express"],["react","React"],["typescript","TypeScript"],["\\.py$","Python files"],["\\.ts$|\\.tsx$","TypeScript/TSX files"],["\\.go$","Go files"],["\\.rs$","Rust files"],["\\.java$","Java files"],["prisma","Prisma"],["graphql","GraphQL"],["websocket|socket.io","Realtime / WebSocket"],["openapi|swagger","OpenAPI"],["mcp","MCP"],["playwright","Playwright"],["mitmproxy","mitmproxy"]];
  const hay = lines.join("\n").toLowerCase();
  for (const [re, label] of hints) if (new RegExp(re, "i").test(hay)) frameworks.push(label);
  const apiLines = lines.filter(l => /\/(api|v\d+|graphql|rpc|ws)\b/i.test(l)).slice(0, 25);
  return { lines: lines.length, frameworks, apiLines };
}
function activeInv() { return S.investigations.find(i => i.id === S.activeId) || S.investigations[0] || null; }

// ---- Phase 2: local Python backend client (optional; browser mode preserved) ----
const BE_KEY = "myriad-backend-url";
function backendUrl() { try { return (localStorage.getItem(BE_KEY) || "").replace(/\/$/, ""); } catch { return ""; } }
async function be(path, opts = {}) {
  const base = backendUrl();
  if (!base) throw new Error("No backend URL configured (Backend tab).");
  const res = await fetch(base + path, { headers: { "Content-Type": "application/json" }, ...opts });
  if (!res.ok) throw new Error(`Backend ${res.status}: ${(await res.text().catch(() => "")).slice(0, 300)}`);
  return res.json();
}
async function beAuthed(body) { return be("/investigations/import", { method: "POST", body: JSON.stringify(body) }); }
function download(filename, content, type = "text/plain") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([content], { type })); a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
const METHODS = ["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","TOOL","WS"];
const methodColor = m => ({ GET:"#7ee2a8", POST:"#ffd479", PUT:"#8ecbff", PATCH:"#f0a6ff", DELETE:"#ff9a9a", TOOL:"#9be8ff" }[m] || "#c9d4e3");

// ---------- exports / generators ----------
function harOfBrowser(inv) {
  return { log: { version: "1.2", creator: { name: "MYRIAD browser", version: "2" }, entries: (inv.endpoints || []).filter(e => e.method !== "TOOL").map(e => ({
    request: { method: e.method, url: e.url || e.path, headers: Object.entries(e.reqHeaders || {}).map(([name, value]) => ({ name, value })), postData: { text: e.reqBody || "" } },
    response: { status: e.status || 0, headers: Object.entries(e.resHeaders || {}).map(([name, value]) => ({ name, value })), content: { text: e.resBody || "" } },
  })) } };
}
function toOpenAPI(inv) {
  const paths = {};
  for (const e of inv.endpoints) {
    if (e.method === "TOOL" || e.method === "WS") continue;
    const p = e.path.startsWith("/") ? e.path : "/" + e.path.replace(/^\s+/, "");
    paths[p] = paths[p] || {};
    paths[p][e.method.toLowerCase()] = {
      summary: `${e.method} ${p}`, operationId: "op_" + Math.abs([...p].reduce((a,c)=>a+c.charCodeAt(0),0)),
      parameters: (e.query ? e.query.split("&").filter(Boolean).map(q => ({ name: q.split("=")[0], in: "query", required: false, schema: { type: "string" } })) : []),
      responses: { [String(e.status || 200)]: { description: "Observed / inferred from captured evidence", content: e.resSchema ? { "application/json": { schema: e.resSchema } } : {} } },
      ...(e.reqSchema ? { requestBody: { content: { "application/json": { schema: e.reqSchema } } } } : {}),
      description: `Evidence: ${e.evidence}. Source: ${e.source}. Auth: ${e.auth.join("; ") || "none observed"}. Pagination: ${e.pagination.join("; ") || "none observed"}.`,
    };
  }
  return JSON.stringify({ openapi: "3.1.0", info: { title: inv.title, version: "1.0.0", description: "Generated by MYRIAD from observed evidence." }, paths: Object.keys(paths).length ? paths : { "/": { get: { summary: "No endpoints yet", responses: { "200": { description: "ok" } } } } } }, null, 2);
}
function toPostman(inv) {
  const item = inv.endpoints.filter(e => e.method !== "TOOL").map(e => ({
    name: `${e.method} ${e.path}`, request: { method: e.method, url: e.url || e.path, header: Object.entries(e.reqHeaders).map(([key,value]) => ({ key, value })), body: e.reqBody ? { mode: "raw", raw: e.reqBody } : undefined },
  }));
  return JSON.stringify({ info: { name: inv.title, schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" }, item }, null, 2);
}
function toMarkdown(inv) {
  const rows = inv.endpoints.map(e => `| ${e.method} | \`${e.path}\` | ${e.status ?? "—"} | ${e.evidence} | ${e.count} |`).join("\n");
  return `# ${inv.title}\n\n- Kind: ${inv.kind}\n- Target: ${inv.target || "—"}\n- Status: ${inv.status}\n- Endpoints: ${inv.endpoints.length}\n\n## Endpoints\n\n| Method | Path | Status | Evidence | Seen |\n|---|---|---|---|---|\n${rows || "| — | — | — | — | 0 |"}\n\n## Evidence notes\n${(inv.notes || []).map(n => "- " + n).join("\n") || "- None yet."}\n\n## Per-endpoint detail\n${inv.endpoints.map(e => `\n### ${e.method} ${e.path}\n- Evidence: ${e.evidence} · Source: ${e.source}\n- Auth observed: ${e.auth.join("; ") || "none"}\n- Pagination observed: ${e.pagination.join("; ") || "none"}\n- Response schema (inferred from body):\n\n\`\`\`json\n${JSON.stringify(e.resSchema ?? "(no JSON body captured)", null, 2)}\n\`\`\`\n`).join("\n")}\n\n_Generated by MYRIAD — conclusions are labelled Observed / Inferred / Hypothesized / Unverified. MYRIAD never invents endpoints._\n`;
}
function genCode(lang, e, base) {
  const url = e.url || ((base || "").replace(/\/$/, "") + e.path);
  const sig = e.path.replace(/[^A-Za-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 50) || "endpoint";
  const body = e.reqBody && /^[\s{[]/.test(e.reqBody) ? e.reqBody.slice(0, 500) : "{}";
  switch (lang) {
    case "Python": return `# Generated by MYRIAD from observed evidence (${e.evidence})\nimport httpx\n\ndef ${sig.lower ? sig : sig.lower()}():\n    r = httpx.request("${e.method}", "${url}",\n        headers={"Accept": "application/json"},\n        json=${body})  # replace with your authorized credentials via env vars\n    r.raise_for_status()\n    return r.json()\n\nif __name__ == "__main__":\n    print(${sig.lower()}())\n`;
    case "JavaScript": return `// Generated by MYRIAD (${e.evidence})\nexport async function ${sig[0].toLowerCase()+sig.slice(1)}() {\n  const res = await fetch(${JSON.stringify(url)}, {\n    method: "${e.method}",\n    headers: { "Accept": "application/json" },\n  });\n  if (!res.ok) throw new Error("HTTP " + res.status);\n  return res.json();\n}\n`;
    case "TypeScript": return `// Generated by MYRIAD (${e.evidence})\ntype ResponseBody = ${JSON.stringify(e.resSchema ?? "unknown")};\n\nexport async function ${sig[0].toLowerCase()+sig.slice(1)}(): Promise<ResponseBody> {\n  const res = await fetch(${JSON.stringify(url)}, { method: "${e.method}", headers: { "Accept": "application/json" } });\n  if (!res.ok) throw new Error("HTTP " + res.status);\n  return res.json() as Promise<ResponseBody>;\n}\n`;
    case "Go": return `// Generated by MYRIAD (${e.evidence})\npackage client\n\nimport ("net/http"; "io")\n\nfunc ${sig[0].toUpperCase()+sig.slice(1)}() ([]byte, error) {\n  req, _ := http.NewRequest("${e.method}", "${url}", nil)\n  req.Header.Set("Accept", "application/json")\n  resp, err := http.DefaultClient.Do(req)\n  if err != nil { return nil, err }\n  defer resp.Body.Close()\n  return io.ReadAll(resp.Body)\n}\n`;
    case "Rust": return `// Generated by MYRIAD (${e.evidence})\n// cargo add reqwest tokio --features json\npub async fn ${sig.toLowerCase()}() -> Result<reqwest::Response, reqwest::Error> {\n    reqwest::Client::new().request(reqwest::Method::from_bytes(b"${e.method}").unwrap(), "${url}").send().await\n}\n`;
    case "Java": return `// Generated by MYRIAD (${e.evidence})\nimport java.net.*; import java.net.http.*;\npublic class MyriadClient {\n  public HttpResponse<String> ${sig[0].toLowerCase()+sig.slice(1)}() throws Exception {\n    var req = HttpRequest.newBuilder(URI.create("${url}")).header("Accept","application/json").method("${e.method}", HttpRequest.BodyPublishers.noBody()).build();\n    return HttpClient.newHttpClient().send(req, HttpResponse.BodyHandlers.ofString());\n  }\n}\n`;
    case "PHP": return `<?php\n// Generated by MYRIAD (${e.evidence})\nfunction ${sig.toLowerCase()}() {\n  $ch = curl_init("${url}");\n  curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => "${e.method}", CURLOPT_HTTPHEADER => ["Accept: application/json"]]);\n  $body = curl_exec($ch); curl_close($ch);\n  return json_decode($body, true);\n}\n`;
    case "C#": return `// Generated by MYRIAD (${e.evidence})\nusing System.Net.Http;\npublic class MyriadClient {\n  public async Task<string> ${sig[0].toUpperCase()+sig.slice(1)}() {\n    using var c = new HttpClient();\n    var req = new HttpRequestMessage(HttpMethod.${e.method[0]+e.method.slice(1).toLowerCase()}, "${url}");\n    var res = await c.SendAsync(req);\n    return await res.Content.ReadAsStringAsync();\n  }\n}\n`;
    case "MCP Server (JSON)": return JSON.stringify({ mcpServers: { [sig]: { command: "python", args: ["-m", "myriad_mcp"], env: { MYRIAD_TOOL: sig }, description: `Adapter generated by MYRIAD for ${e.method} ${e.path}`, inputSchema: e.reqSchema || { type: "object" } } } }, null, 2);
    default: return `// ${lang} generator\n${e.method} ${url}`;
  }
}
const DEMO_HAR = JSON.stringify({ log: { version: "1.2", entries: [
  { request: { method: "GET", url: "https://demo.example-shop.test/api/v2/products?limit=20&page=1", headers: [{ name: "Accept", value: "application/json" }, { name: "Authorization", value: "Bearer DEMOEXAMPLETOKEN1234567890" }] }, response: { status: 200, headers: [{ name: "content-type", value: "application/json" }, { name: "x-ratelimit-remaining", value: "59" }], content: { text: JSON.stringify({ items: [{ id: 101, name: "Widget", price: 9.99, in_stock: true }], total: 42, page: 1, next: "https://demo.example-shop.test/api/v2/products?page=2" }) } } },
  { request: { method: "GET", url: "https://demo.example-shop.test/api/v2/products/101", headers: [{ name: "Accept", value: "application/json" }] }, response: { status: 200, headers: [{ name: "content-type", value: "application/json" }], content: { text: JSON.stringify({ id: 101, name: "Widget", price: 9.99, sku: "W-101" }) } } },
  { request: { method: "POST", url: "https://demo.example-shop.test/api/v2/orders", headers: [{ name: "Content-Type", value: "application/json" }, { name: "Cookie", value: "session=DEMOEXAMPLESESSION" }], postData: { text: JSON.stringify({ product_id: 101, qty: 2 }) } }, response: { status: 201, headers: [{ name: "content-type", value: "application/json" }], content: { text: JSON.stringify({ order_id: 7001, status: "created" }) } } },
  { request: { method: "GET", url: "https://demo.example-shop.test/api/v2/orders/999999", headers: [] }, response: { status: 404, headers: [{ name: "content-type", value: "application/json" }], content: { text: JSON.stringify({ error: "not_found", message: "Order does not exist" }) } } },
]}}, null, 2);

// ---------- UI ----------
export const blocks = {
  myriad(options, api) {
    const { el, card, toast } = api;
    const mode = options.mode || "dashboard";
    const root = el("div.myriad");
    const inv = activeInv();
    const allEps = S.investigations.flatMap(i => i.endpoints.map(e => ({ ...e, invTitle: i.title, invId: i.id })));

    const badge = (txt, color) => el("span.myriad-badge", { style: `border-color:${color};color:${color}` }, txt);

    if (mode === "dashboard") {
      const stats = el("div.myriad-stats",
        stat(api, "Investigations", S.investigations.length), stat(api, "Endpoints (observed)", allEps.length),
        stat(api, "Verified runs in history", S.history.length), stat(api, "Evidence labelled", allEps.filter(e => e.evidence === "Observed").length + " observed"));
      root.append(el("div.myriad-hero", {},
        el("div", {}, el("h2", {}, "MYRIAD — GET API"), el("p", {}, "Investigate websites, APIs, agents, repos and protocols you own or are authorized to inspect. Import HAR traffic, OpenAPI specs, agent configs or URL lists — MYRIAD infers schemas, maps auth & pagination, flags errors, and generates clients, docs and MCP adapters. Core analysis works 100% locally in your browser; no AI provider required.")),
        el("div.myriad-hero-actions", {},
          el("button.myriad-btn.primary", { onclick: () => location.hash = "#/investigate" }, "＋ New investigation"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/api-explorer" }, "Open API Explorer"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/request-lab" }, "Request Lab"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/graph" }, "Investigation Graph"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/evidence" }, "Evidence Explorer"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/ai-chat" }, "AI Assistant"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/plugins" }, "Plugins"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/testing" }, "Testing Lab"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/autonomous" }, "Autonomous Engine"),
          el("button.myriad-btn", { onclick: () => location.hash = "#/compatibility" }, "Compatibility Lab"))));
      root.append(card("Phase 3 — Universal Software Intelligence", el("p.myriad-note", {}, "One investigation engine coordinates websites, APIs, repositories/SDKs, agents, MCP servers, protocols, browser extensions and mobile/desktop traffic — every result uses the same evidence envelope (Observed · Inferred · Hypothesized · Unverified) and an evidence-labelled graph. New workspaces: Graph, Evidence, AI Chat, Plugins, Testing. Depth lives on the local Python backend (AST repo analysis, agent adapters, plugin isolation, schema drift); the browser mirrors the core locally.")));
      root.append(card("Phase 4 — Autonomous evidence-driven engine", el("p.myriad-note", {}, "The Autonomous workspace plans a task DAG, runs specialist investigators (API, Website, Repository, Agent, Protocol, Documentation, Verification), checkpoints every step so runs can resume, and pauses state-changing tasks behind approval gates. Behavioral analysis, API relationships, persistent project memory, opt-in monitoring, evidence-linked reports and the SDK Reconstruction Engine (validated against captured fixtures) are available per investigation. Deterministic by default; AI providers are optional enrichment.")));
      root.append(card("Phase 5 — Universal Compatibility & Reconstruction Engine", el("p.myriad-note", {}, "The Compatibility Lab generates a fixture-backed compatible implementation of the verified interfaces, validates it against recorded fixtures with independent tests, reconstructs workflows with diagrams + executable test plans, runs six-dimension differential comparisons, replays fixtures offline (live replay only with explicit authorization and never with captured credentials), scores each compatibility dimension separately without ever combining them, generates adapters for 8 interface kinds × 5 languages, builds full integration packages (SDKs, MCP server, agent tools, CLI, webhook client, docs, tests, license), and hosts a local-first plugin marketplace with checksum + permission checks.")));
      root.append(stats);
      root.append(card("Recent investigations", S.investigations.length ? el("div.myriad-list", {}, ...S.investigations.slice().reverse().map(i =>
        el("button.myriad-row", { onclick: () => { S.activeId = i.id; S.activeEndpointId = i.endpoints[0]?.id || null; saveState(S); location.hash = "#/api-explorer"; } },
          el("span", {}, el("strong", {}, i.title), el("small", {}, `${i.kind} · ${i.endpoints.length} endpoints · ${i.status}`)),
          badge(i.status, "#7ee2a8")))) : api.empty("No investigations yet. Start one — or load the labelled demo HAR to see discovery in action.")));
      root.append(card("How MYRIAD works — evidence discipline", el("div.myriad-grid4", {},
        evCard("Observed", "#7ee2a8", "Seen directly in HAR, OpenAPI, config or repo files you supplied."),
        evCard("Inferred", "#8ecbff", "Deduced from patterns (e.g. /users/101 + /users/202 → /users/{id})."),
        evCard("Hypothesized", "#ffd479", "Plausible but unconfirmed. Never silently promoted."),
        evCard("Unverified", "#ff9a9a", "Mentioned or guessed externally. Never used to generate live calls without your review."))));
      root.append(card("Modules", el("div.myriad-modules", {}, ...["REST APIs","GraphQL","WebSockets","MCP Servers","AI Agents","Websites","Repositories","Protocols","Request Lab","Code Generator","Plugin-ready design"].map(m => el("span.myriad-mod", {}, m)))));
      root.append(el("p.myriad-ethics", {}, "⚖ Ethics & safety: use only on systems you own or are authorized to assess, public interfaces, and traffic you captured yourself. Secrets are redacted by default. MYRIAD never implements credential theft, auth bypass, or unauthorized access. Active sending requires your explicit click in the Request Lab."));
      return root;
    }

    if (mode === "new") {
      let kind = "REST API", title = "", target = "", data = "", authorized = false, fileName = "";
      const kindSel = el("select.myriad-input", {}, ...["REST API","GraphQL","WebSocket","Website","AI Agent / MCP","Repository","HAR / Traffic","OpenAPI Spec","Protocol"].map(k => el("option", { value: k }, k)));
      kindSel.onchange = () => kind = kindSel.value;
      const titleIn = input(api, "Investigation title *", "e.g. Shop API v2 — checkout flow");
      const targetIn = input(api, "Target URL / repo URL (optional)", "https://example.com  or  github.com/owner/repo");
      const area = el("textarea.myriad-area", { placeholder: "Paste ONE of:\n• HAR JSON (browser devtools → Network → Save all as HAR)\n• OpenAPI / Swagger JSON\n• Agent / MCP config JSON (tools[] / servers[])\n• Repository file list, or a manifest (package.json …)\n• URL list or route lines like:  GET /api/v2/users" });
      area.oninput = () => data = area.value;
      const fileIn = el("input", { type: "file", accept: ".json,.har,.yaml,.yml,.txt,.md" });
      fileIn.onchange = async () => { const f = fileIn.files[0]; if (!f) return; fileName = f.name; area.value = await f.text(); data = area.value; toast("Loaded " + f.name); };
      const authBox = el("input", { type: "checkbox" }); authBox.onchange = () => authorized = authBox.checked;
      const runBtn = el("button.myriad-btn.primary", { onclick: () => {
        const t = titleIn.value.trim() || ("Investigation " + new Date().toLocaleString());
        if (!data.trim() && !targetIn.value.trim()) return toast("Paste HAR / OpenAPI / config data, load a file, or click “Load labelled demo HAR”.");
        if (!authorized) return toast("Tick the authorization box — only investigate systems you own or are authorized to assess.");
        const { endpoints, notes } = parseImport(data);
        const repo = kind === "Repository" || /github\.com/i.test(targetIn.value) ? repoAnalysis(data + "\n" + targetIn.value) : null;
        const inv2 = { id: uid(), title: t, kind, status: endpoints.length ? "Complete" : "Needs evidence", target: targetIn.value.trim(), created: new Date().toISOString(), endpoints, notes: [...notes, ...(fileName ? [`File: ${fileName}`] : [])], repo };
        S.investigations.push(inv2); S.activeId = inv2.id; S.activeEndpointId = endpoints[0]?.id || null; saveState(S);
        toast(`Done: ${endpoints.length} endpoint(s) discovered.`);
        location.hash = "#/api-explorer";
      } }, "▶ Run investigation");
      const demoBtn = el("button.myriad-btn", { onclick: () => { area.value = DEMO_HAR; data = DEMO_HAR; titleIn.value = "DEMO — Example Shop API (synthetic HAR)"; toast("Labelled demo HAR loaded. Tick authorization, then Run."); } }, "Load labelled demo HAR ★");
      root.append(card("New investigation", el("div.myriad-form",
        el("label", {}, "Kind", kindSel), titleIn, targetIn,
        el("label", {}, "Import evidence (HAR · OpenAPI · agent config · repo list · URLs)", area),
        el("label", {}, "…or choose a file (.har / .json / .yaml / .txt)", fileIn),
        el("label.myriad-check", {}, authBox, el("span", {}, "I own this system or have explicit authorization to inspect it. Secrets will be redacted.")),
        el("div.myriad-hero-actions", {}, runBtn, demoBtn))));
      root.append(card("What happens", el("p.myriad-note", {}, "Parsing is deterministic and local: HAR entries / OpenAPI paths are Observed; {id} path normalisation, schema inference, auth, pagination and error detection are Inferred from the evidence. Nothing is fetched from your target during import. If you give only a website URL with no captured traffic, MYRIAD will honestly report “Needs evidence” — capture a HAR (or use Playwright/mitmproxy locally) and import it.")));
      return root;
    }

    if (!inv && mode !== "backend" && mode !== "autonomous") {
      root.append(card("Nothing investigated yet", el("div", {}, el("p", {}, "Create your first investigation to unlock the Explorer, Lab and Code Generator."), el("button.myriad-btn.primary", { onclick: () => location.hash = "#/investigate" }, "＋ New investigation"))));
      return root;
    }

    if (inv) {
      const invSel = el("select.myriad-input", { onchange: (ev) => { S.activeId = ev.target.value; const i2 = activeInv(); S.activeEndpointId = i2?.endpoints[0]?.id || null; saveState(S); document.dispatchEvent(new CustomEvent("myriad-refresh")); } },
        ...S.investigations.map(i => el("option", { value: i.id, selected: i.id === inv.id ? "selected" : null }, `${i.title} (${i.endpoints.length})`)));
      root.append(el("div.myriad-invbar", {}, el("label", {}, "Investigation ", invSel), badge(inv.kind, "#8ecbff"), badge(inv.status, inv.status === "Complete" ? "#7ee2a8" : "#ffd479")));
    }

    const curEp = () => inv.endpoints.find(e => e.id === S.activeEndpointId) || inv.endpoints[0] || null;

    if (mode === "explorer") {
      let filter = "";
      const listBox = el("div.myriad-ep-list");
      const detail = el("div.myriad-detail");
      const renderDetail = () => {
        const e = curEp(); detail.innerHTML = "";
        if (!e) { detail.append(api.empty("No endpoints in this investigation yet.")); return; }
        detail.append(
          el("div.myriad-detail-head", {}, badge(e.method, methodColor(e.method)), el("code.myriad-path", {}, e.path), badge(e.evidence, "#7ee2a8")),
          kv("Full URL", e.url || "—"), kv("Host", e.host || "—"), kv("Status observed", e.status ?? "—"), kv("Seen", (e.count || 1) + "× (grouped)"), kv("Source", e.source),
          kv("Auth observed", e.auth.length ? e.auth.join("; ") : "none observed"),
          kv("Pagination observed", e.pagination.length ? e.pagination.join("; ") : "none observed"),
          el("h4", {}, "Inferred response schema"), el("pre.myriad-pre", {}, JSON.stringify(e.resSchema ?? "(no JSON response body captured)", null, 2)),
          el("h4", {}, "Inferred request schema"), el("pre.myriad-pre", {}, JSON.stringify(e.reqSchema ?? "(no JSON request body captured)", null, 2)),
          el("h4", {}, "Request headers (redacted)"), el("pre.myriad-pre", {}, JSON.stringify(e.reqHeaders, null, 2)),
          e.errorSample ? el("div", {}, el("h4", {}, "Error sample (observed)"), el("pre.myriad-pre.err", {}, e.errorSample)) : "",
          el("div.myriad-hero-actions", {},
            el("button.myriad-btn", { onclick: () => { S.activeEndpointId = e.id; saveState(S); location.hash = "#/request-lab"; } }, "Send in Request Lab →"),
            el("button.myriad-btn", { onclick: () => { S.activeEndpointId = e.id; saveState(S); location.hash = "#/code-docs"; } }, "Generate code →")));
      };
      const renderList = () => {
        listBox.innerHTML = "";
        const q = filter.toLowerCase();
        const rows = inv.endpoints.filter(e => !q || (e.method + " " + e.path + " " + e.url).toLowerCase().includes(q));
        if (!rows.length) listBox.append(api.empty("No endpoints match."));
        rows.forEach(e => listBox.append(el("button.myriad-ep" + (curEp()?.id === e.id ? ".sel" : ""), { onclick: () => { S.activeEndpointId = e.id; saveState(S); renderList(); renderDetail(); } },
          badge(e.method, methodColor(e.method)), el("span.myriad-ep-path", {}, e.path), el("small", {}, `${e.status ?? ""} · ${e.evidence} · ×${e.count || 1}`))));
      };
      const search = el("input.myriad-input", { placeholder: "Search method, path, URL…" }); search.oninput = () => { filter = search.value; renderList(); };
      root.append(el("div.myriad-explorer", {}, el("div", {}, search, listBox, el("div.myriad-hero-actions", {},
        el("button.myriad-btn", { onclick: () => download("openapi.json", toOpenAPI(inv), "application/json") }, "⬇ OpenAPI"),
        el("button.myriad-btn", { onclick: () => download("postman.json", toPostman(inv), "application/json") }, "⬇ Postman"),
        el("button.myriad-btn", { onclick: () => download("docs.md", toMarkdown(inv), "text/markdown") }, "⬇ Markdown docs"))), detail));
      if (inv.repo) root.append(card("Repository analysis (from supplied file list / target)", el("pre.myriad-pre", {}, `Lines analysed: ${inv.repo.lines}\nSignals: ${inv.repo.frameworks.join(", ") || "none detected"}\nPossible API surfaces:\n${inv.repo.apiLines.join("\n") || "(none in supplied text — add route files or an OpenAPI spec)"}`)));
      root.append(card("Investigation notes", el("div", {}, ...(inv.notes || []).map(n => el("p.myriad-note", {}, "• " + n)))));
      renderList(); renderDetail();
      return root;
    }

    if (mode === "lab") {
      const e0 = curEp();
      const epSel = el("select.myriad-input", {}, ...inv.endpoints.map(e => el("option", { value: e.id, selected: e.id === (e0?.id) ? "selected" : null }, `${e.method} ${e.path}`)));
      const mSel = el("select.myriad-input", {}, ...["GET","POST","PUT","PATCH","DELETE","HEAD"].map(m => el("option", { value: m }, m)));
      const urlIn = el("input.myriad-input", {}); const hdrIn = el("textarea.myriad-area.small", { placeholder: 'Headers JSON, e.g. {"Accept":"application/json"}' });
      const bodyIn = el("textarea.myriad-area.small", { placeholder: "Request body (JSON)" });
      const out = el("pre.myriad-pre.lab-out", {}, "Response will appear here. Note: browsers enforce CORS — requests to APIs that don't allow your origin will be blocked by the browser (shown honestly below). For non-CORS targets use the Python/Go clients from Code & Docs, or your own mitmproxy/Playwright setup.");
      const fill = () => { const e = inv.endpoints.find(x => x.id === epSel.value); if (!e) return; S.activeEndpointId = e.id; saveState(S); mSel.value = METHODS.includes(e.method) && e.method !== "TOOL" ? e.method : "GET"; urlIn.value = e.url || e.path; hdrIn.value = JSON.stringify(e.reqHeaders, null, 2); bodyIn.value = e.reqBody || ""; };
      epSel.onchange = fill;
      root.append(card("Request Testing Lab — only send to systems you own / are authorized to test", el("div.myriad-form",
        el("label", {}, "Endpoint", epSel), el("label", {}, "Method", mSel), el("label", {}, "URL", urlIn),
        el("label", {}, "Headers (JSON)", hdrIn), el("label", {}, "Body", bodyIn),
        el("button.myriad-btn.primary", { onclick: async () => {
          out.textContent = "Sending…";
          const headers = tryJSON(hdrIn.value) || {};
          const t0 = performance.now();
          try {
            const res = await fetch(urlIn.value, { method: mSel.value, headers, body: ["GET","HEAD"].includes(mSel.value) ? undefined : (bodyIn.value || undefined) });
            const text = redactText(await res.text());
            const ms = Math.round(performance.now() - t0);
            const hdrs = {}; res.headers.forEach((v, k) => hdrs[k] = v);
            S.history.unshift({ id: uid(), at: new Date().toLocaleString(), method: mSel.value, url: urlIn.value, status: res.status, ms, headers: hdrs, body: text.slice(0, 3000) });
            saveState(S);
            out.textContent = `${mSel.value} ${urlIn.value}\nStatus: ${res.status} ${res.statusText} · ${ms} ms\n\n${JSON.stringify(redactHeaders(hdrs), null, 2)}\n\n${text.slice(0, 4000)}`;
          } catch (err) {
            const ms = Math.round(performance.now() - t0);
            S.history.unshift({ id: uid(), at: new Date().toLocaleString(), method: mSel.value, url: urlIn.value, status: "blocked", ms, headers: {}, body: String(err) });
            saveState(S);
            out.textContent = `Request did not complete (${ms} ms).\n${err}\n\nMost likely: CORS, mixed-content, offline, or wrong URL. This is a browser limitation, not a MYRIAD result. Replay via generated Python/httpx code from Code & Docs.`;
          }
        } }, "▶ Send request"), out)));
      root.append(card("History (this browser)", S.history.length ? el("div.myriad-list", {}, ...S.history.slice(0, 15).map(h =>
        el("div.myriad-row.static", {}, el("span", {}, el("strong", {}, `${h.method} ${h.status}`), el("small", {}, `${h.at} · ${h.ms}ms · ${h.url}`)),
          el("button.myriad-btn.small", { onclick: () => download("response.txt", `${h.method} ${h.url}\nStatus: ${h.status}\n\n${JSON.stringify(h.headers, null, 2)}\n\n${h.body}`) }, "⬇")))) : api.empty("No requests sent yet.")));
      if (e0) fill();
      return root;
    }

    if (mode === "backend") {
      const out = el("pre.myriad-pre", {}, "Not checked yet.");
      const urlIn = el("input.myriad-input", { placeholder: "http://127.0.0.1:8731", value: backendUrl() });
      const check = async () => {
        if (urlIn.value.trim()) { try { localStorage.setItem(BE_KEY, urlIn.value.trim().replace(/\/$/, "")); } catch {} }
        out.textContent = "Checking…";
        try {
          const h = await be("/health");
          S.backend = h; saveState(S);
          out.textContent = JSON.stringify(h, null, 2) + "\n\nConnected ✓ — investigations created here persist in the backend SQLite DB and are shared with the CLI, Python SDK and MCP server.";
        } catch (e) { out.textContent = "Backend unreachable: " + e.message + "\n\nStart it locally:  cd backend && uvicorn myriad_engine.app:app --host 127.0.0.1 --port 8731\n(See docs/ARCH_LINUX.md). Browser mode keeps working without it."; }
      };
      const syncBtn = el("button.myriad-btn", { onclick: async () => {
        out.textContent = "Syncing backend investigations…";
        try {
          const list = await be("/investigations");
          let added = 0;
          for (const inv of list) if (!S.investigations.some(x => x.id === inv.id)) { S.investigations.push(inv); added++; }
          saveState(S);
          out.textContent = `Synced ${list.length} backend investigation(s); ${added} new here. Open API Explorer / Dashboard to use them.`;
        } catch (e) { out.textContent = "Sync failed: " + e.message; }
      } }, "⇅ Sync backend investigations");
      const pushBtn = el("button.myriad-btn", { onclick: async () => {
        out.textContent = "Pushing browser investigations to backend…";
        try {
          let n = 0;
          for (const inv of S.investigations) {
            if (inv._pushed) continue;
            await beAuthed({ title: inv.title, kind: inv.kind, target: inv.target || "", data: JSON.stringify(harOfBrowser(inv)), authorized: true });
            inv._pushed = true; n++;
          }
          saveState(S);
          out.textContent = `Pushed ${n} browser investigation(s) to the backend (re-imported from their captured HAR).`;
        } catch (e) { out.textContent = "Push failed: " + e.message; }
      } }, "⇪ Push browser investigations");
      const pwIn = el("input.myriad-input", { placeholder: "https://your-authorized-site.example" });
      const pwAuth = el("input", { type: "checkbox" });
      const pwOut = el("pre.myriad-pre", {}, "");
      const pwBtn = el("button.myriad-btn.primary", { onclick: async () => {
        if (!pwAuth.checked) return toast("Tick authorization — only crawl sites you own/are authorized to inspect.");
        pwOut.textContent = "Playwright crawling (backend)… can take a30s for several pages.";
        try {
          const inv = await be("/investigations/website", { method: "POST", body: JSON.stringify({ title: "Website: " + pwIn.value, url: pwIn.value, max_pages: 3, authorized: true }) });
          if (!S.investigations.some(x => x.id === inv.id)) S.investigations.push(inv);
          S.activeId = inv.id; S.activeEndpointId = inv.endpoints[0]?.id || null; saveState(S);
          pwOut.textContent = `Done: ${inv.endpoints.length} endpoints from ${(inv.pages || []).length} page(s). → API Explorer`;
          location.hash = "#/api-explorer";
        } catch (e) { pwOut.textContent = "Website investigation failed: " + e.message; }
      } }, "▶ Playwright-investigate site");
      const repoIn = el("input.myriad-input", { placeholder: "https://github.com/owner/repo  or  /local/path/on/the/backend/machine" });
      const repoOut = el("pre.myriad-pre", {}, "");
      const repoBtn = el("button.myriad-btn", { onclick: async () => {
        repoOut.textContent = "Analyzing repository on backend (clones public git URLs to a temp dir)…";
        try {
          const isPath = repoIn.value.startsWith("/");
          const inv = await be("/investigations/repository", { method: "POST", body: JSON.stringify({ title: "Repo: " + repoIn.value, url: isPath ? "" : repoIn.value, path: isPath ? repoIn.value : "" }) });
          if (!S.investigations.some(x => x.id === inv.id)) S.investigations.push(inv);
          S.activeId = inv.id; saveState(S);
          repoOut.textContent = JSON.stringify(inv.repo_analysis || {}, null, 2).slice(0, 5000);
        } catch (e) { repoOut.textContent = "Repo analysis failed: " + e.message; }
      } }, "▶ Analyze repository");
      const mitmOut = el("pre.myriad-pre", {}, "");
      const mitmBtn = el("button.myriad-btn", { onclick: async () => {
        mitmOut.textContent = "Checking mitmproxy on backend…";
        try { const s = await be("/mitm/status"); mitmOut.textContent = JSON.stringify(s, null, 2); }
        catch (e) { mitmOut.textContent = "mitm check failed: " + e.message; }
      } }, "mitmproxy status");
      const aiOut = el("pre.myriad-pre", {}, "");
      const aiBtn = el("button.myriad-btn", { onclick: async () => {
        const e = curEp();
        aiOut.textContent = "Asking configured AI provider (backend)…";
        try {
          const r = await be(`/investigations/${inv.id}/ai/ask`, { method: "POST", body: JSON.stringify({}) });
          aiOut.textContent = r.enabled ? r.answer : ("AI not configured on the backend.\n" + r.message);
        } catch (err) { aiOut.textContent = "AI ask failed: " + err.message; }
      } }, "Ask AI about this investigation");
      root.append(card("Local Python backend (Phase 2)", el("div.myriad-form",
        el("label", {}, "Backend URL (FastAPI)", urlIn),
        el("div.myriad-hero-actions", {}, el("button.myriad-btn.primary", { onclick: check }, "✓ Check connection"), syncBtn, pushBtn), out)));
      root.append(card("Playwright website investigation (backend)", el("div.myriad-form",
        el("label", {}, "Authorized site URL", pwIn),
        el("label.myriad-check", {}, pwAuth, el("span", {}, "I own this site or have explicit authorization to inspect it.")),
        pwBtn, pwOut, el("p.myriad-note", {}, "Captures real browser network traffic + page links via headless Chromium, then runs the shared engine. Requires `playwright install chromium` on the backend machine."))));
      root.append(card("GitHub / local repository analysis (backend)", el("div.myriad-form",
        el("label", {}, "GitHub or git URL — or local path on the backend machine", repoIn), repoBtn, repoOut)));
      root.append(card("mitmproxy + AI (backend)", el("div.myriad-form",
        el("div.myriad-hero-actions", {}, mitmBtn, aiBtn), mitmOut, aiOut,
        el("p.myriad-note", {}, "mitmproxy: install mitmproxy, start capture from the CLI/MCP (`myriad mitm start`), proxy your own device/browser through it, then import the flows file. AI: optional — set MYRIAD_AI_BASE_URL / MYRIAD_AI_API_KEY / MYRIAD_AI_MODEL on the backend (any OpenAI-compatible endpoint, incl. local Ollama/llama.cpp). Core analysis never needs AI."))));
      if (backendUrl()) check();
      return root;
    }

    if (mode === "graph") {
      const g = browserGraph(inv);
      const byKind = {};
      for (const n of g.nodes) (byKind[n.kind] ||= []).push(n.label);
      const svgNS = "http://www.w3.org/2000/svg";
      const W = 880, H = 460;
      const pos = new Map(g.nodes.map((n, i) => {
        const a = (i / Math.max(1, g.nodes.length)) * Math.PI * 2;
        return [n.id, [W / 2 + Math.cos(a) * (W * 0.34), H / 2 + Math.sin(a) * (H * 0.36)]];
      }));
      const svg = document.createElementNS(svgNS, "svg");
      svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("class", "myriad-graph");
      for (const e of g.edges) {
        const [x1, y1] = pos.get(e.from) || [0, 0], [x2, y2] = pos.get(e.to) || [0, 0];
        const line = document.createElementNS(svgNS, "line");
        line.setAttribute("x1", x1); line.setAttribute("y1", y1); line.setAttribute("x2", x2); line.setAttribute("y2", y2);
        line.setAttribute("stroke", e.evidence === "Inferred" ? "#ffd479" : "#7ee2a8");
        line.setAttribute("stroke-dasharray", e.evidence === "Inferred" ? "5 4" : "none");
        line.setAttribute("stroke-width", "1.4"); line.setAttribute("opacity", ".75");
        const title = document.createElementNS(svgNS, "title"); title.textContent = `${e.relation} — ${e.evidence} (${(e.refs || []).join(", ")})`;
        line.appendChild(title); svg.appendChild(line);
      }
      const labelOf = id => (g.nodes.find(n => n.id === id) || {}).label || id;
      for (const n of g.nodes) {
        const [x, y] = pos.get(n.id);
        const c = document.createElementNS(svgNS, "circle");
        c.setAttribute("cx", x); c.setAttribute("cy", y); c.setAttribute("r", n.kind === "investigation" ? 14 : 9);
        c.setAttribute("fill", n.kind === "investigation" ? "#7ee2a8" : "#16232e");
        c.setAttribute("stroke", "#7ee2a8");
        const t = document.createElementNS(svgNS, "title"); t.textContent = `${n.kind}: ${n.label}`;
        c.appendChild(t); svg.appendChild(c);
        const tx = document.createElementNS(svgNS, "text");
        tx.setAttribute("x", x + 12); tx.setAttribute("y", y + 4); tx.setAttribute("fill", "var(--ink)"); tx.setAttribute("font-size", "11");
        tx.textContent = String(n.label).slice(0, 42); svg.appendChild(tx);
      }
      root.append(card(`Investigation graph — ${inv.title}`, svg,
        el("p.myriad-note", {}, `Solid green = Observed edges · dashed amber = Inferred edges. Hover any node/edge for its evidence refs. ${g.nodes.length} nodes, ${g.edges.length} edges (${g.edges.filter(e => e.evidence === "Observed").length} observed, ${g.edges.filter(e => e.evidence === "Inferred").length} inferred). Built locally from this investigation's captured evidence.`)));
      root.append(card("Nodes by kind", el("div", {}, ...Object.entries(byKind).map(([k, v]) => el("p.myriad-note", {}, `${k}: ${v.slice(0, 8).join(" · ")}${v.length > 8 ? ` … +${v.length - 8}` : ""}`)))));
      return root;
    }

    if (mode === "evidence") {
      const evs = inv.evidence && inv.evidence.length ? inv.evidence : (inv.endpoints || []).map(e => ({ kind: "endpoint", label: e.evidence, summary: `${e.method} ${e.path} status=${e.status} auth=${(e.auth || []).join("; ") || "none"}`, refs: [e.url || e.path], source: e.source }));
      const colors = { Observed: "#7ee2a8", Inferred: "#8ecbff", Hypothesized: "#ffd479", Unverified: "#ff9a9a" };
      const q = el("input.myriad-input", { placeholder: "Search evidence (e.g. auth, database, token)…" });
      const box = el("div.myriad-list");
      const render = () => {
        box.innerHTML = "";
        const term = q.value.toLowerCase();
        const rows = evs.filter(e => !term || (e.summary + " " + e.kind + " " + (e.refs || []).join(" ")).toLowerCase().includes(term));
        if (!rows.length) box.append(api.empty("No evidence matches — capture HAR/repo/agent data first."));
        for (const e of rows.slice(0, 120)) box.append(el("div.myriad-row.static", {},
          el("span", {}, el("strong", {}, e.summary), el("small", {}, `${e.kind} · ${(e.refs || []).join(", ").slice(0, 160)} · source: ${e.source || ""}`)),
          badge(e.label || "Observed", colors[e.label] || "#c9d4e3")));
      };
      q.oninput = render;
      root.append(card(`Evidence explorer — ${inv.title} (${evs.length} items, all labelled)`, el("div.myriad-form", {}, q, box)));
      root.append(card("Suggested next experiments (gap-driven)", el("div", {}, ...browserExperiments(inv).map(x => el("p.myriad-note", {}, `• [${x.label}] ${x.suggestion} — ${x.why}`)))));
      return root;
    }

    if (mode === "chat") {
      const msgs = el("div.myriad-chatlog");
      const qin = el("input.myriad-input", { placeholder: "Ask about this system… e.g. How is authentication handled? What databases are used?" });
      const say = (who, text) => msgs.append(el("div.myriad-chatmsg." + who, {}, el("strong", {}, who === "you" ? "You" : "MYRIAD"), el("pre.myriad-pre", {}, text)));
      const answer = async (text) => {
        say("you", text);
        if (backendUrl()) {
          try {
            const r = await be("/assistant/ask", { method: "POST", body: JSON.stringify({ question: text, investigation_id: S.activeId }) });
            say("bot", r.answer + (r.ai_enrichment ? "\n\n— AI enrichment —\n" + r.ai_enrichment : ""));
            return;
          } catch (e) { /* fall through to local grounding */ }
        }
        say("bot", browserAnswer(inv, text));
      };
      qin.addEventListener("keydown", ev => { if (ev.key === "Enter" && qin.value.trim()) { const t = qin.value; qin.value = ""; answer(t); } });
      root.append(card(`AI Investigation Assistant — ${inv.title}`, el("div.myriad-form", {}, msgs, el("div.myriad-hero-actions", {}, qin, el("button.myriad-btn.primary", { onclick: () => { const t = qin.value.trim(); if (t) { qin.value = ""; answer(t); } } }, "Ask")))));
      root.append(card("Shortcuts", el("div.myriad-hero-actions", {},
        ...["How is authentication handled?", "Which endpoints were discovered?", "What errors were observed?", "What is still unverified?", "Suggest next experiments"].map(q =>
          el("button.myriad-btn.small", { onclick: () => answer(q) }, q)))));
      say("bot", "Ask me anything about the evidence. Every factual claim cites its refs, and labels (Observed/Inferred/Hypothesized/Unverified) are shown. With the Phase-2 backend connected I also search across all investigations and can use your configured AI provider.");
      return root;
    }

    if (mode === "compat") {
      const beErr = (e) => "Backend unreachable or not configured (" + e.message + "). Start it with: cd backend && uvicorn myriad_engine.app:app --host 127.0.0.1 --port 8731, then set its URL in the Backend tab. The Compatibility Lab always needs the local Python backend — it never runs in the browser.";
      const implOut = el("pre.myriad-pre", {}, "No implementation generated yet.");
      const scoreBox = el("div.myriad-list", {});
      const dlBox = el("div.myriad-hero-actions", {});
      const addDownloads = (files, prefix = "") => {
        dlBox.replaceChildren();
        const all = files || {};
        const names = Object.keys(all);
        if (!names.length) { dlBox.append(el("span.myriad-note", {}, "No files to download.")); return; }
        for (const name of names.slice(0, 60)) dlBox.append(el("button.myriad-btn.small", { onclick: () => download(prefix + name.replace(/\//g, "__"), all[name]) }, "⬇ " + name));
        dlBox.append(el("button.myriad-btn.small", { onclick: () => download(prefix + "all_files.json", JSON.stringify(all, null, 2), "application/json") }, "⬇ all files (JSON)"));
      };
      const renderScores = (scores) => {
        scoreBox.replaceChildren();
        if (!scores) return;
        for (const [name, d] of Object.entries(scores.dimensions || {})) {
          const observable = d.score !== null && d.score !== undefined;
          scoreBox.append(el("div.myriad-row.static", {},
            el("span", {}, el("strong", {}, name), el("small", {}, d.note || "")),
            el("span", {}, badge(observable ? `${Math.round(d.score * 100)}%` : "not observable", observable ? "#7ee2a8" : "#ffd479"),
              el("small", {}, `verified ${d.verified} · inferred ${d.inferred} · unsupported ${d.unsupported} · unknown ${d.unknown}`))));
        }
        scoreBox.append(el("p.myriad-note", {}, `Aggregate: ${scores.aggregate === null ? "none — dimensions are never combined" : scores.aggregate}. ${scores.disclaimer || ""}`));
      };
      const buildImpl = async () => {
        implOut.textContent = "Generating compatible implementation + validating against fixtures…";
        try {
          const r = await be(`/investigations/${inv.id}/compat/implementation`, { method: "POST", body: JSON.stringify({ include_unverified: false, validate: true }) });
          addDownloads(r.implementation.files, "compat__");
          renderScores(r.scores);
          implOut.textContent = JSON.stringify({ disclosure: r.implementation.disclosure, kind: r.implementation.kind,
            supported: (r.implementation.supported || []).map(s => s.operation || s),
            unsupported: (r.implementation.unsupported || []).map(s => s.operation || s),
            unknown: (r.implementation.unknown || []).length, validation: r.validation }, null, 2).slice(0, 8000);
          toast("Compatible implementation generated and validated offline.");
        } catch (e) { implOut.textContent = beErr(e); }
      };
      const loadContracts = async () => {
        implOut.textContent = "Loading verified contracts…";
        try { implOut.textContent = JSON.stringify(await be(`/investigations/${inv.id}/contracts`), null, 2).slice(0, 9000); }
        catch (e) { implOut.textContent = beErr(e); }
      };
      const wfOut = el("pre.myriad-pre", {}, "No workflows reconstructed yet.");
      const loadWorkflows = async () => {
        wfOut.textContent = "Reconstructing workflows…";
        try {
          const w = await be(`/investigations/${inv.id}/workflows`);
          wfOut.textContent = JSON.stringify({ count: w.count, kind_counts: w.kind_counts,
            workflows: w.workflows.map(x => ({ id: x.id, kind: x.kind, name: x.name, label: x.label, steps: (x.steps || []).length, gaps: x.gaps })),
            test_plan_counts: w.test_plan_counts, diagram: w.diagram }, null, 2).slice(0, 9000);
        } catch (e) { wfOut.textContent = beErr(e); }
      };
      const others = S.investigations.filter(i => i.id !== inv.id);
      const diffSel = el("select.myriad-input", {}, ...(others.length ? others : [inv]).map(i => el("option", { value: i.id }, `${i.title} (${i.endpoints.length} endpoints)`)));
      const diffOut = el("pre.myriad-pre", {}, "Pick a second investigation and compare.");
      let lastDiff = null;
      const runDiff = async () => {
        diffOut.textContent = "Comparing evidence…";
        try {
          lastDiff = await be("/differential/compare", { method: "POST", body: JSON.stringify({ a: inv.id, b: diffSel.value }) });
          diffOut.textContent = JSON.stringify({ a: lastDiff.a, b: lastDiff.b, summary: lastDiff.summary,
            endpoints: lastDiff.endpoints.map(e => ({ endpoint: e.endpoint, compatible: e.compatible, differences: e.differences })),
            labels: lastDiff.labels }, null, 2).slice(0, 8000);
        } catch (e) { diffOut.textContent = beErr(e); }
      };
      const fxOut = el("pre.myriad-pre", {}, "No fixtures loaded yet.");
      const liveUrl = el("input.myriad-input", { placeholder: "https://your-authorized-target.example" });
      const liveAuth = el("input", { type: "checkbox" });
      const loadFixtures = async () => {
        fxOut.textContent = "Loading fixtures…";
        try { fxOut.textContent = JSON.stringify(await be(`/investigations/${inv.id}/fixtures`), null, 2).slice(0, 9000); }
        catch (e) { fxOut.textContent = beErr(e); }
      };
      const replayOffline = async () => {
        fxOut.textContent = "Replaying fixtures offline against the generated implementation…";
        try { fxOut.textContent = JSON.stringify(await be(`/investigations/${inv.id}/fixtures/replay`, { method: "POST", body: JSON.stringify({ mode: "offline" }) }), null, 2).slice(0, 9000); }
        catch (e) { fxOut.textContent = beErr(e); }
      };
      const replayLive = async () => {
        if (!liveAuth.checked) { toast("Tick the authorization box first — live replay only runs against systems you are authorized to test."); return; }
        if (!liveUrl.value.trim()) { toast("Enter the authorized base URL first."); return; }
        fxOut.textContent = "Replaying fixtures live (authorized)…";
        try { fxOut.textContent = JSON.stringify(await be(`/investigations/${inv.id}/fixtures/replay`, { method: "POST", body: JSON.stringify({ mode: "live", base_url: liveUrl.value.trim(), authorized: true }) }), null, 2).slice(0, 9000); }
        catch (e) { fxOut.textContent = beErr(e); }
      };
      const kinds = ["rest", "graphql", "jsonrpc", "websocket", "mcp-server", "agent-tools", "sdk", "webhook"];
      const langs = ["python", "typescript", "javascript", "go", "rust"];
      const kindSel = el("select.myriad-input", {}, ...kinds.map(k => el("option", { value: k }, k)));
      const langSel = el("select.myriad-input", {}, ...langs.map(l => el("option", { value: l }, l)));
      const adOut = el("pre.myriad-pre", {}, "No adapter generated yet.");
      const genAdapter = async () => {
        adOut.textContent = "Generating adapter…";
        try {
          const r = await be(`/investigations/${inv.id}/adapter`, { method: "POST", body: JSON.stringify({ kind: kindSel.value, language: langSel.value, include_unverified: false }) });
          addDownloads(r.files, `adapter-${r.kind}-${r.language}__`);
          adOut.textContent = JSON.stringify({ kind: r.kind, language: r.language, detected: r.detected, operation_count: r.operation_count,
            operations: (r.operations || []).map(o => o.name || o.operation || o), excluded: r.excluded, validation: r.validation,
            limitations: r.limitations, install: r.install, license: r.license, disclosure: r.disclosure, files: Object.keys(r.files || {}) }, null, 2).slice(0, 8000);
        } catch (e) { adOut.textContent = beErr(e); }
      };
      const intLangs = { python: true, typescript: true, javascript: false };
      const intBox = el("div.myriad-hero-actions", {}, ...Object.keys(intLangs).map(l => {
        const cb = el("input", { type: "checkbox" });
        cb.checked = intLangs[l];
        cb.onchange = () => { intLangs[l] = cb.checked; };
        return el("label.myriad-check", {}, cb, " " + l);
      }));
      const intOut = el("pre.myriad-pre", {}, "No integration package built yet.");
      const buildInteg = async () => {
        const chosen = Object.keys(intLangs).filter(l => intLangs[l]);
        intOut.textContent = "Building integration package and running generated tests…";
        try {
          const r = await be(`/investigations/${inv.id}/integration`, { method: "POST", body: JSON.stringify({ languages: chosen, include_unverified: false, validate: true }) });
          addDownloads(r.files, "integration__");
          intOut.textContent = JSON.stringify({ name: r.name, file_count: r.file_count, license: r.license, disclosure: r.disclosure,
            validation: r.validation, files: Object.keys(r.files || {}) }, null, 2).slice(0, 8000);
        } catch (e) { intOut.textContent = beErr(e); }
      };
      root.append(card("Compatibility Lab — evidence-first reconstruction (Phase 5)",
        el("p.myriad-quote", {}, "“Fixture-backed observable-behaviour layer — recorded responses replay, everything else returns 501.”"),
        el("p.myriad-note", {}, "Everything here is computed by the local Python backend from this investigation's Observed/Inferred evidence only. The generated implementation reproduces recorded responses and returns 501 for everything else — it is not a reimplementation of the original service, and full compatibility is never claimed."),
        el("div.myriad-hero-actions", {},
          el("button.myriad-btn.primary", { onclick: buildImpl }, "▶ Generate + validate compatible implementation"),
          el("button.myriad-btn", { onclick: loadContracts }, "View contracts")),
        implOut, dlBox));
      root.append(card("Compatibility scores — separate dimensions, never combined", scoreBox));
      root.append(card("Workflow reconstruction", el("div.myriad-form", {}, el("button.myriad-btn", { onclick: loadWorkflows }, "Reconstruct workflows + test plan"), wfOut)));
      root.append(card("Differential compare (six dimensions)", el("div.myriad-form", {},
        el("label", {}, others.length ? "Compare current investigation against" : "No other investigation yet — comparing against itself", diffSel),
        el("div.myriad-hero-actions", {}, el("button.myriad-btn", { onclick: runDiff }, "Run differential comparison"),
          el("button.myriad-btn", { onclick: () => lastDiff ? download("compat-diff.json", JSON.stringify(lastDiff, null, 2), "application/json") : toast("Run a comparison first.") }, "⬇ Export report (JSON)")),
        diffOut)));
      root.append(card("Fixtures & regression replay", el("div.myriad-form", {},
        el("div.myriad-hero-actions", {},
          el("button.myriad-btn", { onclick: loadFixtures }, "List verified fixtures"),
          el("button.myriad-btn.primary", { onclick: replayOffline }, "▶ Offline fixture replay (regression)")),
        el("p.myriad-note", {}, "Live replay is opt-in. Captured credentials are never replayed. Only use a target you own or are explicitly authorized to assess."),
        el("label", {}, "Authorized base URL for live replay", liveUrl),
        el("label.myriad-check", {}, liveAuth, " I confirm I am authorized to send these recorded requests to this target"),
        el("div.myriad-hero-actions", {}, el("button.myriad-btn", { onclick: replayLive }, "Send live replay (authorized)")),
        fxOut)));
      root.append(card("Universal adapter generator", el("div.myriad-form", {},
        el("div.myriad-hero-actions", {}, el("label", {}, "Interface ", kindSel), el("label", {}, "Language ", langSel)),
        el("div.myriad-hero-actions", {}, el("button.myriad-btn.primary", { onclick: genAdapter }, "Generate adapter")),
        el("p.myriad-note", {}, "Python adapters are executed offline against a recording transport; JavaScript is syntax-checked only when node exists; TypeScript, Go and Rust files are emitted but not compiled in-app. Zero-operation adapters are reported honestly, not padded."),
        adOut)));
      root.append(card("Universal integration package", el("div.myriad-form", {},
        el("div", {}, "Languages: ", intBox),
        el("div.myriad-hero-actions", {}, el("button.myriad-btn.primary", { onclick: buildInteg }, "Build integration package + run generated tests")),
        el("p.myriad-note", {}, "Produces SDK clients (Python/TypeScript/JavaScript), an MCP server, agent tool adapters, CLI, webhook client, docs/OpenAPI, fixtures, license and a self-contained generated test suite that is executed before the package is returned."),
        intOut)));
      return root;
    }

    if (mode === "plugins") {
      const out = el("pre.myriad-pre", {}, "Backend plugins load from backend/plugins/ on the Python server.");
      const load = async () => {
        out.textContent = "Listing plugins on backend…";
        try {
          const list = await be("/plugins");
          out.textContent = JSON.stringify(list, null, 2).slice(0, 6000);
        } catch (e) { out.textContent = "Backend unreachable (" + e.message + "). Start the Phase-2 server (docs/ARCH_LINUX.md) — plugin execution is isolated subprocesses on the backend, never in-browser eval of third-party code."; }
      };
      const runBtn = el("button.myriad-btn", { onclick: async () => {
        out.textContent = "Running example plugin on this investigation…";
        try {
          const r = await be("/plugins/run", { method: "POST", body: JSON.stringify({ plugin_dir: "plugins/example-har-tools", investigation_id: inv.id, allow_permissions: ["read:supplied-evidence"] }) });
          out.textContent = JSON.stringify(r, null, 2).slice(0, 6000);
        } catch (e) { out.textContent = "Plugin run failed: " + e.message; }
      } }, "▶ Run example-har-tools on current investigation");
      root.append(card("Plugin manager (backend-isolated execution)", el("div.myriad-form",
        el("div.myriad-hero-actions", {}, el("button.myriad-btn.primary", { onclick: load }, "List plugins"), runBtn),
        el("p.myriad-note", {}, "Plugins are directories with plugin.json manifests (targets, inputs/outputs, permissions, entrypoint). MYRIAD validates manifests against a permission allowlist and runs plugins in isolated subprocesses with timeouts — third-party code never runs in this page. See backend/plugins/example-har-tools/ and docs/ARCH_LINUX.md (Phase 3 section)."), out)));
      const qIn = el("input.myriad-input", { placeholder: "search query (name, tag, description)" });
      const pathIn = el("input.myriad-input", { placeholder: "plugin directory, e.g. plugins/example-compat-report" });
      const nameIn = el("input.myriad-input", { placeholder: "plugin name" });
      const permsIn = el("input.myriad-input", { placeholder: "granted permissions, comma-separated e.g. read:supplied-evidence" });
      const mkOut = el("pre.myriad-pre", {}, "Marketplace not loaded yet.");
      const show = async (label, fn) => {
        mkOut.textContent = label + "…";
        try { mkOut.textContent = JSON.stringify(await fn(), null, 2).slice(0, 8000); }
        catch (e) { mkOut.textContent = "Marketplace call failed: " + e.message + " (requires the local Python backend; nothing runs in the browser)."; }
      };
      const perms = () => permsIn.value.split(",").map(s => s.trim()).filter(Boolean);
      root.append(card("Plugin Marketplace (Phase 5)", el("div.myriad-form", {},
        el("p.myriad-note", {}, "Local-first marketplace: publish copies files only, install checks manifest, checksum, version compatibility and explicit permission grants — installed plugins run only in the backend's isolated subprocess runner and are never executed in this page."),
        el("label", {}, "Search catalog", qIn),
        el("div.myriad-hero-actions", {},
          el("button.myriad-btn", { onclick: () => show("Searching", () => be(`/marketplace/search?query=${encodeURIComponent(qIn.value.trim())}`)) }, "Search"),
          el("button.myriad-btn", { onclick: () => show("Loading catalog", () => be("/marketplace")) }, "List catalog"),
          el("button.myriad-btn", { onclick: () => show("Loading installed", () => be("/marketplace/installed")) }, "List installed")),
        el("label", {}, "Plugin directory (validate / publish)", pathIn),
        el("div.myriad-hero-actions", {},
          el("button.myriad-btn", { onclick: () => show("Validating", () => be("/marketplace/validate", { method: "POST", body: JSON.stringify({ plugin_dir: pathIn.value.trim() }) })) }, "Validate"),
          el("button.myriad-btn", { onclick: () => show("Publishing", () => be("/marketplace/publish", { method: "POST", body: JSON.stringify({ plugin_dir: pathIn.value.trim(), author: "", license: "MIT", tags: [] }) })) }, "Publish to catalog")),
        el("label", {}, "Plugin name (install / run / remove)", nameIn),
        el("label", {}, "Permissions you grant (comma-separated)", permsIn),
        el("div.myriad-hero-actions", {},
          el("button.myriad-btn.primary", { onclick: () => show("Installing", () => be("/marketplace/install", { method: "POST", body: JSON.stringify({ name: nameIn.value.trim(), allow_permissions: perms() }) })) }, "Install"),
          el("button.myriad-btn", { onclick: () => show("Running", () => be("/marketplace/run", { method: "POST", body: JSON.stringify({ name: nameIn.value.trim(), investigation_id: inv.id, allow_permissions: perms() }) })) }, "▶ Run on current investigation"),
          el("button.myriad-btn", { onclick: () => show("Removing", () => be(`/marketplace/${encodeURIComponent(nameIn.value.trim())}`, { method: "DELETE" })) }, "Remove")),
        mkOut)));
      load();
      return root;
    }

    if (mode === "testing") {
      const a = inv, b = S.investigations.find(x => x.id !== a.id) || a;
      const cmpSel = el("select.myriad-input", {}, ...S.investigations.map(x => el("option", { value: x.id, selected: x.id === b.id && x.id !== a.id ? "selected" : null }, x.title)));
      const out = el("pre.myriad-pre", {}, "");
      const doCompare = () => {
        const other = S.investigations.find(x => x.id === cmpSel.value) || b;
        const ka = new Map((a.endpoints || []).map(e => [`${e.method} ${e.path}`, e]));
        const kb = new Map((other.endpoints || []).map(e => [`${e.method} ${e.path}`, e]));
        const onlyA = [...ka.keys()].filter(k => !kb.has(k)), onlyB = [...kb.keys()].filter(k => !ka.has(k));
        const common = [...ka.keys()].filter(k => kb.has(k));
        const drift = common.filter(k => JSON.stringify(ka.get(k)?.resSchema) !== JSON.stringify(kb.get(k)?.resSchema));
        out.textContent = `Compare: "${a.title}" vs "${other.title}"\n\nOnly in A (${onlyA.length}): ${onlyA.join(", ") || "—"}\nOnly in B (${onlyB.length}): ${onlyB.join(", ") || "—"}\nCommon: ${common.length}\nSchema differences (Inferred): ${drift.length}${drift.length ? "\n" + drift.join("\n") : ""}\n\nNote: "only in" means absent from that evidence set — not proof of non-existence.`;
      };
      const suiteBtn = el("button.myriad-btn", { onclick: () => {
        const cases = (a.endpoints || []).filter(e => e.method !== "TOOL").map(e => ({ method: e.method, url: e.url || e.path, expected_status: e.status, expected_schema: e.resSchema }));
        download("myriad-regression-suite.json", JSON.stringify({ investigation: a.title, cases }, null, 2), "application/json");
        out.textContent = `Regression suite exported: ${cases.length} case(s) with expected status + schema. Run it from the backend (POST /testing/run, authorized) or your CI.`;
      } }, "⬇ Export regression suite");
      root.append(card("Compatibility & schema-drift comparison", el("div.myriad-form",
        el("label", {}, "Compare current investigation against", cmpSel),
        el("div.myriad-hero-actions", {}, el("button.myriad-btn.primary", { onclick: doCompare }, "Compare / detect drift"), suiteBtn), out)));
      const runBtn2 = el("button.myriad-btn", { onclick: async () => {
        out.textContent = "Building + running regression suite on backend (authorized targets only)…";
        try {
          const suite = await be(`/investigations/${a.id}/testing/suite`);
          const r = await be("/testing/run", { method: "POST", body: JSON.stringify({ suite, authorized: true }) });
          out.textContent = JSON.stringify(r, null, 2);
        } catch (e) { out.textContent = "Backend run failed: " + e.message + "\n\n(Export the suite above and run it with your own authorized runner if the backend is offline.)"; }
      } }, "▶ Run suite on backend");
      root.children[0].append(runBtn2);
      doCompare();
      return root;
    }

    if (mode === "autonomous") {
      const types = ["api","website","repository","agent","mcp-server","protocol","browser-extension","mobile-traffic","desktop-traffic"];
      const tSel = el("select.myriad-input", {}, ...types.map(t => el("option", { value: t }, t)));
      const titleIn = input(api, "Run title", "e.g. Shop API — autonomous baseline");
      const targetIn = input(api, "Target (site URL / git URL / owner/repo)", "https://…  or  github.com/owner/repo");
      const pathIn = input(api, "Local path on the backend machine (repository / unpacked extension)", "/path/to/repo");
      const dataArea = el("textarea.myriad-area.small", { placeholder: "Optional evidence text: HAR · OpenAPI · agent/MCP config · protocol log" });
      const authBox = el("input", { type: "checkbox" });
      const planOut = el("pre.myriad-pre", {}, "No run yet. A plan is only a task DAG — nothing executes until you press Execute run.");
      const runOut = el("pre.myriad-pre", {}, "No run loaded.");
      const gateBox = el("div.myriad-list", {});
      const runsOut = el("pre.myriad-pre", {}, "Not loaded.");
      const artOut = el("pre.myriad-pre", {}, "Artefacts for the current investigation appear here.");
      let runId = null;

      const renderRun = (run) => {
        runId = run.id;
        runOut.textContent = JSON.stringify({ run_id: run.id, status: run.status, target_type: run.target_type, target: run.target,
          tasks: run.tasks.map(t => ({ id: t.id, kind: t.kind, investigator: t.investigator, state: t.state, attempts: t.attempts, note: t.note, error: t.last_error || undefined })),
          events: (run.events || []).slice(-12).map(e => `${String(e.at).slice(11, 19)} ${e.type}: ${e.detail}`),
          investigations: run.investigation_ids || [] }, null, 2);
        gateBox.replaceChildren();
        const blocked = run.tasks.filter(t => t.state === "needs_approval" || ((run.approval_required || []).includes(t.id) && t.state !== "completed" && t.state !== "skipped"));
        if (!blocked.length) gateBox.append(el("p.myriad-note", {}, "No tasks are waiting for approval."));
        for (const t of blocked) {
          gateBox.append(el("div.myriad-row.static", {},
            el("span", {}, el("strong", {}, t.kind), el("small", {}, t.title + (t.state === "needs_approval" ? " · waiting for approval" : ""))),
            el("span.myriad-hero-actions", {},
              el("button.myriad-btn.small.primary", { onclick: async () => { try { renderRun(await be(`/autonomous/runs/${run.id}/approve`, { method: "POST", body: JSON.stringify({ task_id: t.id, approve: true }) })); toast("Task approved. Press Execute/Resume to run it."); } catch (e) { toast("Approve failed: " + e.message); } } }, "Approve"),
              el("button.myriad-btn.small", { onclick: async () => { try { renderRun(await be(`/autonomous/runs/${run.id}/approve`, { method: "POST", body: JSON.stringify({ task_id: t.id, approve: false }) })); } catch (e) { toast("Reject failed: " + e.message); } } }, "Reject"))));
        }
      };
      const act = async (suffix, label) => {
        if (!runId) return toast("Create or load a run first.");
        runOut.textContent = label + "…";
        try { renderRun(await be(`/autonomous/runs/${runId}/${suffix}`, { method: "POST" })); }
        catch (e) { runOut.textContent = label + " failed: " + e.message; }
      };
      const loadRuns = async () => {
        runsOut.textContent = "Loading runs…";
        try {
          const runs = await be("/autonomous/runs");
          if (!runs.length) { runsOut.textContent = "No runs on the backend yet."; return; }
          runsOut.textContent = runs.map(r => `${r.id}  ${String(r.status).padEnd(17)} ${r.completed}/${r.tasks} tasks  ${r.target || ""}`).join("\n") + "\n\nSelect a run to load it:";
          for (const r of runs.slice(-8).reverse()) {
            runsOut.append(el("div.myriad-hero-actions", {}, el("button.myriad-btn.small", { onclick: async () => { try { renderRun(await be(`/autonomous/runs/${r.id}`)); } catch (e) { toast("Load failed: " + e.message); } } }, "Load " + r.id)));
          }
        } catch (e) { runsOut.textContent = "Backend unreachable (" + e.message + "). Start it with: cd backend && uvicorn myriad_engine.app:app --host 127.0.0.1 --port 8731 (docs/ARCH_LINUX.md)."; }
      };
      const planBtn = el("button.myriad-btn.primary", { onclick: async () => {
        planOut.textContent = "Creating plan…";
        try {
          const run = await be("/autonomous/plan", { method: "POST", body: JSON.stringify({ target_type: tSel.value, title: titleIn.value.trim(), target: targetIn.value.trim(), path: pathIn.value.trim(), data: dataArea.value, authorized: authBox.checked }) });
          renderRun(run);
          planOut.textContent = `Plan created: ${run.tasks.length} task(s), ${(run.approval_required || []).length} behind approval gates.\n` + run.tasks.map(t => `- ${t.kind} [${t.investigator}] depends on ${t.depends_on.length} task(s)`).join("\n") + "\n\nPress Execute run — approval-gated tasks will stop at needs_approval and are never auto-run or fake-completed.";
        } catch (e) { planOut.textContent = "Planning failed: " + e.message + "\n\nStart the local backend (docs/ARCH_LINUX.md) to use autonomous runs. Planning is a backend capability; browser-only mode keeps working for manual investigations."; }
      } }, "Plan (task DAG)");
      const useCur = el("button.myriad-btn.small", { onclick: () => { if (!inv) return toast("No current investigation."); dataArea.value = JSON.stringify(harOfBrowser(inv)); tSel.value = "api"; titleIn.value = "Run: " + inv.title; toast("Current investigation exported as HAR evidence. Tick authorization, then Plan."); } }, "Use current investigation (HAR export)");
      const show = (label, fn) => async () => { artOut.textContent = label + "…"; try { const r = await fn(inv.id); artOut.textContent = typeof r === "string" ? r : JSON.stringify(r, null, 2).slice(0, 9000); } catch (e) { artOut.textContent = label + " failed: " + e.message + (backendUrl() ? "" : "\nSet the backend URL in the Backend tab first."); } };
      const artBtns = inv ? el("div.myriad-hero-actions", {},
        el("button.myriad-btn", { onclick: show("Report", (id) => be(`/investigations/${id}/report`).then(r => r.markdown || r)) }, "Report (markdown)"),
        el("button.myriad-btn", { onclick: show("Behavioral analysis", (id) => be(`/investigations/${id}/behavior`)) }, "Behavioral analysis"),
        el("button.myriad-btn", { onclick: show("API relationships", (id) => be(`/investigations/${id}/relationships`)) }, "API relationships"),
        el("button.myriad-btn", { onclick: show("SDK reconstruction", (id) => be(`/investigations/${id}/sdk/reconstruct`, { method: "POST", body: JSON.stringify({ languages: ["python", "typescript", "go"] }) }).then(r => ({ validation: r.validation, manifest: r.manifest, files: Object.fromEntries(Object.entries(r.files || {}).map(([k, v]) => [k, Object.keys(v)])) }))) }, "SDK reconstruction + fixture validation"),
        el("button.myriad-btn", { onclick: show("Agent reconstruction lab", (id) => be(`/investigations/${id}/agent-lab`)) }, "Agent Reconstruction Lab")
      ) : el("p.myriad-note", {}, "Open an investigation first (Investigate → Run) to generate reports, behavioral analysis, relationships and reconstructed SDKs for it.");
      root.append(card("Autonomous orchestrator (local backend)", el("div.myriad-form",
        el("label", {}, "Target type", tSel), titleIn, targetIn, pathIn,
        el("label", {}, "Evidence text (optional)", dataArea),
        el("label.myriad-check", {}, authBox, el("span", {}, "I own these systems or have explicit authorization to investigate them. Active tasks still stop at approval gates.")),
        el("div.myriad-hero-actions", {}, planBtn, useCur,
          el("button.myriad-btn", { onclick: () => act("execute", "Executing") }, "▶ Execute run"),
          el("button.myriad-btn", { onclick: () => act("resume", "Resuming") }, "Resume from checkpoint"),
          el("button.myriad-btn", { onclick: () => act("cancel", "Cancelling") }, "Cancel run"),
          el("button.myriad-btn", { onclick: loadRuns }, "↻ List runs")),
        planOut, runOut)));
      root.append(card("Approval gates — state-changing tasks never run without you", gateBox));
      root.append(card("Runs stored on the backend (checkpointed JSON per run)", runsOut));
      root.append(card("Phase 4 artefacts for the current investigation", el("div.myriad-form", artBtns, artOut)));
      return root;
    }

    if (mode === "code") {
      const e0 = curEp();
      const langs = ["TypeScript","JavaScript","Python","Go","Rust","Java","PHP","C#","MCP Server (JSON)"];
      S.lang = langs.includes(S.lang) ? S.lang : "TypeScript";
      const langSel = el("select.myriad-input", {}, ...langs.map(l => el("option", { value: l, selected: l === S.lang ? "selected" : null }, l)));
      const epSel = el("select.myriad-input", {}, ...inv.endpoints.map(e => el("option", { value: e.id, selected: e.id === e0?.id ? "selected" : null }, `${e.method} ${e.path}`)));
      const baseIn = input(api, "Base URL override (optional)", "https://api.example.com");
      const preview = el("pre.myriad-pre.code", {});
      const render = () => { const e = inv.endpoints.find(x => x.id === epSel.value) || curEp(); if (!e) return; S.activeEndpointId = e.id; S.lang = langSel.value; saveState(S); preview.textContent = genCode(langSel.value, e, baseIn.value); };
      langSel.onchange = render; epSel.onchange = render; baseIn.oninput = render;
      root.append(card("Universal Code Generator — from verified findings only", el("div.myriad-form",
        el("label", {}, "Language / adapter", langSel), el("label", {}, "Endpoint", epSel), baseIn, preview,
        el("div.myriad-hero-actions", {},
          el("button.myriad-btn.primary", { onclick: () => { const e = inv.endpoints.find(x => x.id === epSel.value); if (e) download(`myriad-${langSel.value.replace(/[^A-Za-z]+/g,"").toLowerCase() || "client"}.txt`, genCode(langSel.value, e, baseIn.value)); } }, "⬇ Download generated code"),
          el("button.myriad-btn", { onclick: () => download("openapi.json", toOpenAPI(inv), "application/json") }, "⬇ OpenAPI spec"),
          el("button.myriad-btn", { onclick: () => download("postman.json", toPostman(inv), "application/json") }, "⬇ Postman collection"),
          el("button.myriad-btn", { onclick: () => download("documentation.md", toMarkdown(inv), "text/markdown") }, "⬇ Documentation (.md)")))));
      root.append(card("MCP / agent access", el("p.myriad-note", {}, "Generate an “MCP Server (JSON)” adapter above for the selected endpoint, or export the full OpenAPI/Postman/Markdown bundle. For a persistent local MCP server + CLI + Python SDK on your own machine, run the full open-source stack (FastAPI + MCP) — this browser build deliberately keeps the same file formats so exports drop straight in.")));
      render();
      return root;
    }
    return root;
  },
};

// ---- Phase 3 browser-side graph / evidence / assistant (mirror of backend semantics) ----
function browserGraph(inv) {
  const nodes = new Map(), edges = [];
  const add = (kind, label) => { const id = `${kind}:${label}`; if (!nodes.has(id)) nodes.set(id, { id, kind, label }); return id; };
  const edge = (from, to, relation, evidence, refs) => edges.push({ from, to, relation, evidence, refs: refs || [] });
  const root = add("investigation", inv.title || "?");
  if (inv.target) edge(root, add("target", inv.target), "investigates", "Observed", [inv.target]);
  for (const e of inv.endpoints || []) {
    const en = add("endpoint", `${e.method} ${e.path}`);
    edge(root, en, "discovered", e.evidence || "Observed", [e.source || ""]);
    if (e.host) edge(en, add("host", e.host), "served_by", "Observed", [e.url || ""]);
    if (e.status) edge(en, add("status", String(e.status)), "returned", "Observed", [e.source || ""]);
    if ((e.auth || []).length) edge(en, add("auth", "authentication observed"), "protected_by", "Observed", e.auth);
    if ((e.pagination || []).length) edge(en, add("pagination", "pagination observed"), "paginated_by", "Observed", e.pagination);
  }
  for (const t of ((inv.agent_report || {}).tools || [])) edge(root, add("tool", t.name), "exposes_tool", "Observed", [t.source || ""]);
  for (const p of (inv.pages || [])) {
    const pn = add("page", p.url);
    edge(root, pn, "visited", "Observed", [p.url]);
    for (const l of (p.links || []).slice(0, 15)) edge(pn, add("page", l), "links_to", "Observed", [p.url]);
  }
  const code = (inv.artifacts || {}).codebase || inv.repo_analysis || null;
  if (code && code.routes) for (const r of code.routes) {
    const rn = add("route", `${r.method} ${r.path}`);
    edge(root, rn, "defines_route", "Observed", [`${r.file}:${r.line}`]);
    edge(rn, add("handler", r.handler || "?"), "handled_by", "Observed", [`${r.file}:${r.line}`]);
  }
  return { nodes: [...nodes.values()], edges };
}
function browserExperiments(inv) {
  const out = [];
  const eps = inv.endpoints || [];
  if (!eps.length) out.push({ label: "Hypothesized", suggestion: "Capture a HAR (devtools/mitmproxy, your own session) or import OpenAPI.", why: "No endpoints discovered yet." });
  if (eps.length && !eps.some(e => e.resSchema)) out.push({ label: "Hypothesized", suggestion: "Re-capture with response bodies, then re-import.", why: "Schemas cannot be inferred without bodies." });
  if (eps.length && !eps.some(e => (e.auth || []).length)) out.push({ label: "Hypothesized", suggestion: "Capture an authenticated session (your own account).", why: "No auth mechanism observed." });
  if (!out.length) out.push({ label: "Hypothesized", suggestion: "Export + regression-test this baseline after changes.", why: "Baseline exists; keep it reproducible." });
  return out;
}
function browserAnswer(inv, q) {
  const evs = (inv.endpoints || []).map(e => ({ label: e.evidence || "Observed", text: `${e.method} ${e.path} — status ${e.status ?? "—"}, auth: ${(e.auth || []).join("; ") || "none observed"}, pagination: ${(e.pagination || []).join("; ") || "none observed"}`, refs: [e.url || e.path] }));
  const ql = (q || "").toLowerCase();
  let rows = evs;
  if (/\bexperiment|next step|suggest/.test(ql)) return "Suggested experiments (authorized targets only):\n" + browserExperiments(inv).map(x => `- [${x.label}] ${x.suggestion} — ${x.why}`).join("\n");
  if (/unverif|missing|incomplete|gap/.test(ql)) return "Incomplete findings (local):\n" + browserExperiments(inv).map(x => `- [${x.label}] ${x.suggestion} — ${x.why}`).join("\n");
  if (/auth/.test(ql)) rows = evs.filter(e => /(auth: (?!none))/.test(e.text));
  else if (/error|404|fail/.test(ql)) rows = evs.filter(e => /status [45]/.test(e.text));
  else if (/pagina/.test(ql)) rows = evs.filter(e => /pagination: (?!none)/.test(e.text));
  else if (/unverif|missing|incomplete|gap/.test(ql)) return "Incomplete findings (local):\n" + browserExperiments(inv).map(x => `- [${x.label}] ${x.suggestion} — ${x.why}`).join("\n") + `\n- ${evs.filter(e => !inv.endpoints[0]?.resSchema).length} endpoint(s) may lack inferred schemas if bodies weren't captured.`;
  else if (/experiment|next|test/.test(ql)) return "Suggested experiments (authorized targets only):\n" + browserExperiments(inv).map(x => `- [${x.label}] ${x.suggestion} — ${x.why}`).join("\n");
  const head = rows.length ? rows.slice(0, 12).map(c => `- [${c.label}] ${c.text} (refs: ${c.refs.join(", ")})`).join("\n")
    : "- No matching evidence in this investigation. Capture HAR/OpenAPI/repo evidence first — I won't guess.";
  return `Grounded answer from "${inv.title}" evidence (connect the Phase-2 backend for cross-investigation search + optional AI):\n${head}`;
}

function stat(api, label, value) { return api.el("div.myriad-stat", {}, api.el("div.myriad-stat-num", {}, String(value)), api.el("div.myriad-stat-label", {}, label)); }
function evCard(title, color, desc) {
  const d = document.createElement("div");
  const h = document.createElement("strong"); h.textContent = title; h.style.color = color;
  const p = document.createElement("p"); p.textContent = desc;
  d.append(h, p); return d;
}
function kv(k, v) { const d = document.createElement("div"); d.className = "myriad-kv"; const a=document.createElement("span"); a.textContent=k; const b=document.createElement("strong"); b.textContent=String(v??"—"); d.append(a,b); return d; }
function input(api, label, ph) {
  const i = api.el("input.myriad-input", { placeholder: ph || "" });
  const l = api.el("label", {}, label, i);
  // Label element carries .value proxying the inner input, so callers can do titleIn.value
  Object.defineProperty(l, "value", { get: () => i.value, set: (v) => { i.value = v; }, configurable: true });
  l._input = i;
  return l;
}

export const css = `
@media (min-width:641px){.top{flex-wrap:wrap}.tabs{flex-wrap:wrap;row-gap:.25rem}}
@media (max-width:640px){.tabs{overflow-x:auto}}
html,body{overflow-x:clip}
.top{gap:.45rem 1rem;padding-top:.55rem;padding-bottom:.55rem}
.tabs{gap:.15rem;row-gap:.2rem}
.tabs a{padding:.35rem .6rem;font-size:.9rem}
.screen{min-height:100vh;min-height:100svh;padding-top:clamp(1rem,3vw,2.2rem)}
.eyebrow{font-size:.86rem}
.stat-label,.group{font-size:.84rem}
.muted,.stat-hint,.count{font-weight:500}
.card{box-shadow:0 16px 36px -28px #4ade80aa}
.myriad{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--ink);max-width:100%;overflow-x:clip;font-variant-numeric:slashed-zero;animation:myriad-in .24s ease-out both}
@keyframes myriad-in{from{opacity:0}to{opacity:1}}
.myriad p,.myriad h2,.myriad h4,blockquote{hanging-punctuation:first last allow-end}
.myriad-quote{display:block;text-indent:-.42em;margin:.15rem 0 .35rem;font-size:.95rem!important;line-height:1.6;color:#c2ecd3;font-style:normal}
@media (prefers-reduced-motion:reduce){.myriad,.myriad *{animation:none!important;transition:none!important}}
.myriad-hero{display:flex;gap:1rem;flex-wrap:wrap;align-items:flex-start;justify-content:space-between;background:linear-gradient(135deg,#091d14,#0f281d);border:1px solid #1f4d38;border-radius:16px;padding:1.15rem 1.2rem;margin-bottom:.9rem;color:#dff5e6;box-shadow:0 16px 36px -22px #4ade8077}
.myriad-hero h2{margin:.1rem 0 .4rem;font-size:1.6rem;letter-spacing:.02em}
.myriad-hero p{max-width:640px;line-height:1.6;color:#c2ecd3;margin:0;font-size:.98rem}
.myriad-hero-actions{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center;margin-top:.6rem}
.myriad-btn{background:#12241b;color:#dff5e6;border:1px solid #28523c;border-radius:999px;padding:.5rem 1.05rem;cursor:pointer;font:600 .9rem ui-monospace,monospace;white-space:nowrap;transition:border-color .16s ease,background .16s ease,transform .16s ease}
.myriad-btn:hover{border-color:#7ee2a8;transform:translateY(-1px)}
.myriad-btn:focus-visible,.myriad-input:focus-visible,.myriad-area:focus-visible,.myriad-ep:focus-visible,.myriad-row:focus-visible,.myriad select:focus-visible{outline:2px solid #7ee2a8;outline-offset:2px}
.myriad-btn.primary{background:#7ee2a8;color:#06281a;border-color:#7ee2a8;box-shadow:0 8px 20px -10px #4ade8099}
.myriad-btn.small{padding:.34rem .68rem;font-size:.86rem}
.myriad-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.7rem;margin-bottom:.9rem}
.myriad-stat{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:.95rem;text-align:center;box-shadow:0 14px 30px -24px #4ade80aa}
.myriad-stat-num{font-size:1.9rem;font-weight:800;color:#7ee2a8;font-variant-numeric:tabular-nums}
.myriad-stat-label{font-size:.84rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;font-weight:700}
.myriad-list{display:flex;flex-direction:column;gap:.5rem}
.myriad-row{display:flex;justify-content:space-between;align-items:center;gap:.8rem;width:100%;text-align:left;background:color-mix(in srgb,var(--ink) 5%,transparent);border:1px solid var(--line);border-radius:12px;padding:.7rem .9rem;cursor:pointer;color:var(--ink);min-width:0;transition:border-color .16s ease,box-shadow .16s ease}
.myriad-row:not(.static):hover{border-color:#4ade80;box-shadow:0 8px 18px -14px #4ade80cc}
.myriad-row.static{cursor:default}
.myriad-row small{display:block;color:var(--muted);font-size:.88rem;line-height:1.5;margin-top:.15rem;font-weight:500}
.myriad-badge{border:1px solid;border-radius:999px;padding:.18rem .6rem;font-size:.82rem;font-weight:700;white-space:nowrap}
.myriad-grid4{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:.7rem}
.myriad-grid4>div{border:1px solid var(--line);border-radius:12px;padding:.8rem}
.myriad-grid4 p{color:var(--muted);font-size:.9rem;line-height:1.55}
.myriad-modules{display:flex;flex-wrap:wrap;gap:.45rem}
.myriad-mod{border:1px solid var(--line);border-radius:999px;padding:.35rem .75rem;font-size:.88rem}
.myriad-ethics{color:var(--muted);font-size:.9rem;line-height:1.6;border:1px dashed var(--line);border-radius:12px;padding:.8rem}
.myriad-form{display:flex;flex-direction:column;gap:.8rem;min-width:0}
.myriad-form label{display:flex;flex-direction:column;gap:.35rem;font-size:.88rem;font-weight:600}
.myriad-input,.myriad-area{width:100%;max-width:100%;box-sizing:border-box;background:#0c1a12;border:1px solid #28523c;border-radius:10px;padding:.6rem .7rem;color:#dff5e6;font:inherit;color-scheme:dark}
.myriad select{color-scheme:dark;background-color:#0c1a12;color:#dff5e6}
.myriad select option,.myriad select optgroup{background-color:#0c1a12;color:#dff5e6}
.myriad select option:checked{background-color:#1f4d38;color:#f2fff6}
.myriad-area{min-height:180px} .myriad-area.small{min-height:90px}
.myriad-check{flex-direction:row !important;align-items:flex-start;font-weight:500 !important}
.myriad-note{color:var(--muted);line-height:1.6;font-size:.93rem}
.myriad-invbar{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin-bottom:1rem}
.myriad-invbar select{max-width:420px}
.myriad-explorer{display:grid;grid-template-columns:minmax(260px,380px) 1fr;gap:1rem;align-items:start}
.myriad-ep-list{display:flex;flex-direction:column;gap:.4rem;margin:.6rem 0;max-height:560px;overflow:auto}
.myriad-ep{display:flex;gap:.5rem;align-items:center;text-align:left;background:transparent;border:1px solid var(--line);border-radius:10px;padding:.55rem .7rem;cursor:pointer;color:var(--ink);flex-wrap:wrap}
.myriad-ep.sel{border-color:#7ee2a8;background:color-mix(in srgb,#7ee2a8 12%,transparent)}
.myriad-ep-path{font-weight:700;word-break:break-all}
.myriad-ep small{color:var(--muted);width:100%;font-size:.88rem;font-weight:500}
.myriad-detail{border:1px solid var(--line);border-radius:14px;padding:1rem;background:var(--card);min-width:0;box-shadow:0 16px 34px -26px #4ade80aa}
.myriad-detail-head{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;margin-bottom:.8rem}
.myriad-path{font-size:1.05rem;font-weight:800;word-break:break-all}
.myriad-kv{display:flex;justify-content:space-between;gap:1rem;border-bottom:1px solid var(--line);padding:.45rem 0;font-size:.9rem}
.myriad-kv span{color:var(--muted)} .myriad-kv strong{text-align:right;word-break:break-word;min-width:0}
.myriad-pre{background:#08160f;color:#c8f7d9;border:1px solid #1f4d38;border-radius:12px;padding:.9rem;overflow:auto;font-size:.9rem;line-height:1.6;max-height:min(420px,58svh);white-space:pre-wrap;word-break:break-word;font-variant-numeric:slashed-zero;box-shadow:0 14px 30px -24px #4ade80aa}
.myriad-pre.err{color:#ffb3b3}
.myriad-pre.code{max-height:min(520px,62svh)}
.myriad h4{margin:1rem 0 .4rem;font-size:.94rem;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.myriad-graph{width:100%;height:auto;background:color-mix(in srgb,var(--ink) 5%,transparent);border:1px solid var(--line);border-radius:14px}
.myriad-chatlog{display:flex;flex-direction:column;gap:.6rem;max-height:420px;overflow:auto}
.myriad-chatmsg{border:1px solid var(--line);border-radius:12px;padding:.6rem .8rem}
.myriad-chatmsg.you{background:color-mix(in srgb,#7ee2a8 10%,transparent)}
.myriad-chatmsg pre{margin-top:.4rem}
@media(max-width:820px){.myriad-explorer{grid-template-columns:1fr}}
@media(max-width:640px){.tabs{flex-wrap:wrap;overflow-x:visible}}
`;
