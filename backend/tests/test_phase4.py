"""Phase 4 tests: autonomous orchestrator, multi-agent investigators, behavioral
analysis, API relationships, website structure discovery, SDK reconstruction +
fixture validation, Agent Reconstruction Lab, investigation memory, monitoring
diff, reports, plus Phase 4 API + MCP wiring. Deterministic, offline (no network).
"""
import json
import os

import pytest

os.environ.setdefault("MYRIAD_DB", ":memory:")

from myriad_engine.behavior import analyze_behavior, compare_endpoints, relationship_graph
from myriad_engine.memory import Memory, compare_snapshot
from myriad_engine.multiagent import SPECIALISTS, detect_conflicts, plan_tasks
from myriad_engine.orchestrator import APPROVAL_REQUIRED, Orchestrator
from myriad_engine.reports import build_report
from myriad_engine.sdk_recon import build_agent_lab, reconstruct_sdk, validate_python_fixtures
from myriad_engine.siteintel import analyze_pages, discover_sitemap, forms_evidence, parse_html_intel, probe_form_actions
from myriad_engine.store import Store
from myriad_engine.universal import investigate
from test_engine import DEMO_HAR


def har_inv():
    return investigate("api", title="Shop", data=DEMO_HAR, authorized=True)


def make_orch(tmp_path):
    return Orchestrator(str(tmp_path / "runs"))


def make_store(tmp_path):
    return Store(str(tmp_path / "store.db"))


# ------------------------------------------------------------------ orchestrator
def test_plan_is_dag_and_executes_happy_path(tmp_path):
    orch, store = make_orch(tmp_path), make_store(tmp_path)
    run = orch.plan("api", title="Auto shop", data=DEMO_HAR, authorized=True)
    assert run["status"] == "planned"
    kinds = [t["kind"] for t in run["tasks"]]
    assert kinds == ["traffic-import", "relationship-discovery", "verify", "report"]
    assert all(t["investigator"] in SPECIALISTS for t in run["tasks"])
    # dependency edges point at real task ids
    ids = {t["id"] for t in run["tasks"]}
    assert all(d in ids for t in run["tasks"] for d in t["depends_on"])

    done = orch.execute(run["id"], store=store)
    assert done["status"] == "complete"
    assert all(t["state"] == "completed" for t in done["tasks"])
    by_kind = {t["kind"]: t for t in done["tasks"]}
    for k in ("traffic-import", "relationship-discovery", "report"):
        assert by_kind[k]["output_refs"], f"{k} must carry real output refs"
    assert by_kind["verify"]["state"] == "completed" and by_kind["verify"]["attempts"] == 1
    assert isinstance(done["results"][by_kind["verify"]["id"]], dict)
    assert done["investigation_ids"], "traffic-import must persist an investigation"
    inv = store.get_investigation(done["investigation_ids"][0])
    assert inv and len(inv["endpoints"]) == 4
    assert inv.get("report") and "Observed" in inv["report"]["markdown"]
    rel = done["artifacts"]["relationship_graph"]
    assert rel["edges"] and all(e["label"] in ("Observed", "Inferred") for e in rel["edges"])
    assert any(e["type"] == "task_completed" for e in done["events"])


def test_unauthorized_traffic_plan_does_not_fake_completion(tmp_path):
    orch, store = make_orch(tmp_path), make_store(tmp_path)
    run = orch.plan("api", title="No auth", data=DEMO_HAR, authorized=False)
    out = orch.execute(run["id"], store=store, max_retries=0)
    first = out["tasks"][0]
    assert first["state"] == "failed" and "PermissionError" in first["last_error"]
    assert out["status"] != "complete"
    assert not out["investigation_ids"]
    assert out["tasks"][1]["state"] != "completed"  # dependent task never ran


def test_approval_gate_blocks_until_approved_then_runs_real_probe(tmp_path, monkeypatch):
    """Website flow: state-changing task stops at needs_approval, is NEVER faked,
    and after approval performs a read-only HEAD probe."""
    import myriad_engine.siteintel as siteintel
    import myriad_engine.website as website_mod

    fake_pages = [{
        "url": "https://shop.test/checkout", "title": "Checkout", "status": 200,
        "links": ["https://shop.test/cart"], "scripts": [],
        "forms": [{"action": "/api/checkout", "method": "post", "action_url": "https://shop.test/api/checkout",
                   "state_changing": True, "fields": [{"name": "email", "type": "email", "required": True}],
                   "field_count": 1}],
        "nav_links": [{"href": "https://shop.test/cart", "in_nav": True, "text": "Cart"}],
        "client_routes": ["#/cart"], "inline_endpoints": ["/api/cart"],
    }]
    fake_endpoints = [{"id": "e1", "method": "GET", "url": "https://shop.test/api/cart", "host": "shop.test",
                       "path": "/api/cart", "query": "", "status": 200, "evidence": "Observed", "source": "Playwright capture",
                       "reqHeaders": {}, "resHeaders": {}, "reqBody": "", "resBody": "", "resSchema": None,
                       "reqSchema": None, "auth": [], "pagination": [], "graphql": False, "errorSample": "", "count": 1}]

    def fake_crawl(url, *, authorized, max_pages=3, **kw):
        assert authorized is True
        intel = analyze_pages(fake_pages, fake_endpoints, url)
        return {"pages": fake_pages, "endpoints": fake_endpoints, "notes": ["fake crawl for test"],
                "captured_requests": 1, "sitemap": {"sitemap_urls": [], "notes": []}, "site_intel": intel}

    monkeypatch.setattr(website_mod, "investigate_website", fake_crawl)
    probed = []
    monkeypatch.setattr(siteintel, "probe_form_actions",
                        lambda actions, fetcher=None: (probed.append(list(actions)) or
                                                       {"method": "HEAD", "count": len(actions),
                                                        "results": [{"url": a, "status": 204, "reachable": True, "label": "Observed"} for a in actions],
                                                        "note": "stub probe"}))

    orch, store = make_orch(tmp_path), make_store(tmp_path)
    run = orch.plan("website", title="Shop site", target="https://shop.test", authorized=True)
    gate = [t for t in run["tasks"] if t["kind"] == "active-probe"]
    assert len(gate) == 1 and gate[0]["id"] in run["approval_required"]
    assert APPROVAL_REQUIRED == {"active-probe", "form-submit", "request-send", "website-interact"}

    out = orch.execute(run["id"], store=store)
    probe_task = next(t for t in out["tasks"] if t["kind"] == "active-probe")
    assert probe_task["state"] == "needs_approval"
    assert not probe_task["approved"] and probe_task["output_refs"] == []
    assert out["status"] == "awaiting_approval"
    assert probed == [], "no probe may run before approval"
    # the rest of the plan (crawl → api discovery → forms → verify → report) did complete
    assert next(t for t in out["tasks"] if t["kind"] == "form-analysis")["state"] == "completed"
    assert next(t for t in out["tasks"] if t["kind"] == "report")["state"] == "completed"
    # approving an ordinary task is rejected
    with pytest.raises(ValueError):
        orch.approve(run["id"], next(t for t in out["tasks"] if t["kind"] == "report")["id"])

    orch.approve(run["id"], gate[0]["id"], approve=True)
    done = orch.execute(run["id"], store=store)
    probe_task = next(t for t in done["tasks"] if t["kind"] == "active-probe")
    assert probe_task["state"] == "completed" and probe_task["approved"] is True
    assert probed == [["https://shop.test/api/checkout"]]
    assert done["results"][probe_task["id"]]["probe"]["method"] == "HEAD"
    assert done["status"] == "complete"


def test_rejected_approval_skips_task(tmp_path, monkeypatch):
    import myriad_engine.website as website_mod
    monkeypatch.setattr(website_mod, "investigate_website",
                        lambda url, *, authorized, max_pages=3, **kw: {"pages": [], "endpoints": [], "notes": [],
                                                                        "captured_requests": 0, "sitemap": {"sitemap_urls": []},
                                                                        "site_intel": analyze_pages([], [], url)})
    orch, store = make_orch(tmp_path), make_store(tmp_path)
    run = orch.plan("website", title="Site", target="https://x.test", authorized=True)
    gate = next(t for t in run["tasks"] if t["kind"] == "active-probe")
    orch.execute(run["id"], store=store)
    orch.approve(run["id"], gate["id"], approve=False)
    done = orch.execute(run["id"], store=store)
    assert next(t for t in done["tasks"] if t["kind"] == "active-probe")["state"] == "skipped"
    assert done["status"] == "complete"


def test_resume_from_checkpoint_does_not_rerun_completed(tmp_path):
    orch, store = make_orch(tmp_path), make_store(tmp_path)
    run = orch.plan("api", title="Resume test", data=DEMO_HAR, authorized=True)
    first = orch.execute(run["id"], store=store)
    attempts_before = {t["id"]: t["attempts"] for t in first["tasks"]}
    assert all(t["state"] == "completed" for t in first["tasks"])

    # Simulate an interrupted run: a fresh Orchestrator instance loads the JSON checkpoint,
    # one task is left mid-flight ("running") as if the process died.
    fresh = Orchestrator(str(tmp_path / "runs"))
    loaded = fresh.load(run["id"])
    assert loaded and loaded["status"] == "complete" and len(loaded["tasks"]) == 4
    victim = loaded["tasks"][-1]
    victim["state"] = "running"
    loaded["status"] = "running"
    fresh.save(loaded)

    resumed = fresh.resume(run["id"], store=store)
    assert resumed["status"] == "complete"
    for t in resumed["tasks"]:
        if t["id"] == victim["id"]:
            assert t["attempts"] == attempts_before[t["id"]] + 1 and t["state"] == "completed"
        else:
            assert t["attempts"] == attempts_before[t["id"]], "completed tasks must not be re-executed on resume"
    assert any(e["type"] == "resumed" for e in resumed["events"])
    assert [r["id"] for r in fresh.list_runs()] == [run["id"]]


def test_retry_then_succeed_and_retry_then_fail(tmp_path, monkeypatch):
    import myriad_engine.multiagent as ma

    orch, store = make_orch(tmp_path), make_store(tmp_path)
    real = ma.execute_task
    calls = {"n": 0}

    def flaky(task, run, store=None):
        if task["kind"] == "traffic-import":
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("transient failure")
        return real(task, run, store=store)

    monkeypatch.setattr(ma, "execute_task", flaky)
    run = orch.plan("api", title="Flaky", data=DEMO_HAR, authorized=True)
    out = orch.execute(run["id"], store=store, max_retries=1)
    t1 = out["tasks"][0]
    assert t1["state"] == "completed" and t1["attempts"] == 2
    assert any(e["type"] == "task_retry" for e in out["events"])
    assert out["status"] == "complete"

    def always_fail(task, run, store=None):
        if task["kind"] == "traffic-import":
            raise RuntimeError("permanent failure")
        return real(task, run, store=store)

    monkeypatch.setattr(ma, "execute_task", always_fail)
    run2 = orch.plan("api", title="Broken", data=DEMO_HAR, authorized=True)
    out2 = orch.execute(run2["id"], store=store, max_retries=1)
    t = out2["tasks"][0]
    assert t["state"] == "failed" and t["attempts"] == 2
    assert "permanent failure" in t["last_error"]
    assert any(e["type"] == "task_failed" for e in out2["events"])
    assert out2["status"] == "incomplete"
    assert not any(x["state"] == "completed" for x in out2["tasks"])


def test_cancellation(tmp_path):
    orch = make_orch(tmp_path)
    run = orch.plan("api", title="Cancel me", data=DEMO_HAR, authorized=True)
    cancelled = orch.cancel(run["id"])
    assert cancelled["status"] == "cancelled"
    assert all(t["state"] == "cancelled" for t in cancelled["tasks"])
    assert any(e["type"] == "cancelled" for e in cancelled["events"])
    after = orch.execute(run["id"])
    assert after["status"] == "cancelled" and all(t["state"] == "cancelled" for t in after["tasks"])


def test_limits_max_tasks_and_time(tmp_path):
    orch, store = make_orch(tmp_path), make_store(tmp_path)
    run = orch.plan("api", title="Limited", data=DEMO_HAR, authorized=True)
    run["limits"]["max_tasks"] = 2
    orch.save(run)
    out = orch.execute(run["id"], store=store)
    states = [t["state"] for t in out["tasks"]]
    assert states.count("completed") == 2 and states.count("skipped") == 2
    assert any("max_tasks" in (t.get("note") or "") for t in out["tasks"])

    run2 = orch.plan("api", title="Timed", data=DEMO_HAR, authorized=True)
    run2["limits"]["timeout_s"] = -1
    orch.save(run2)
    out2 = orch.execute(run2["id"], store=store)
    assert all(t["state"] == "skipped" for t in out2["tasks"])
    assert any(e["type"] == "limit" for e in out2["events"])


def test_repository_plan_end_to_end(tmp_path):
    fix = os.path.join(os.path.dirname(__file__), "fixtures", "sample_app")
    orch, store = make_orch(tmp_path), make_store(tmp_path)
    run = orch.plan("repository", title="Repo", path=fix)
    out = orch.execute(run["id"], store=store)
    assert out["status"] == "complete"
    assert [t["kind"] for t in out["tasks"]] == ["repo-analysis", "api-discovery", "verify", "report"]
    inv = store.get_investigation(out["investigation_ids"][0])
    assert inv["artifacts"]["codebase"]["routes"]


# ------------------------------------------------------------------ multi-agent
def test_specialists_and_conflict_detection():
    assert {"api-investigator", "website-investigator", "repository-investigator", "agent-investigator",
            "protocol-investigator", "documentation-investigator", "verification-investigator"} == set(SPECIALISTS)
    inv = har_inv()
    assert detect_conflicts(inv) == [] or all("issue" in c for c in detect_conflicts(inv))
    dup = json.loads(json.dumps(inv["endpoints"][0]))
    dup["status"] = 500
    inv2 = dict(inv, endpoints=inv["endpoints"] + [dup])
    conflicts = detect_conflicts(inv2)
    assert any("Conflicting observed statuses" in c["issue"] for c in conflicts)
    # planning covers every supported target type and never invents unknown kinds
    for tt in ("api", "website", "repository", "agent", "mcp-server", "protocol", "browser-extension",
               "mobile-traffic", "desktop-traffic"):
        tasks = plan_tasks(tt, target="https://x.test", authorized=True)
        assert tasks and all(t["investigator"] in SPECIALISTS for t in tasks)
    with pytest.raises(ValueError):
        plan_tasks("quantum-toaster")


# ------------------------------------------------------------------ behavior
def test_behavioral_analysis_variants_and_state(tmp_path):
    inv = har_inv()
    beh = analyze_behavior(inv)
    assert beh["findings"] and all(f["label"] in ("Observed", "Inferred", "Hypothesized", "Unverified") for f in beh["findings"])
    assert all(f["refs"] for f in beh["findings"])
    assert any(f["kind"] == "pagination" for f in beh["findings"])
    assert any(f["kind"] == "auth-mechanism" for f in beh["findings"])
    assert any(f["kind"] == "error-pattern" for f in beh["findings"])
    # single-observation parameter record
    assert any(v["endpoint"] == "GET /api/v2/products" for v in beh["parameter_variants"])

    # Build an investigation with two observations of the same template that differ in
    # query params, auth and status -> variation must be detected and labelled.
    base = inv["endpoints"][0]           # GET /api/v2/products
    second = json.loads(json.dumps(base))
    second["id"] = "dup-1"
    second["query"] = "limit=20&page=2&sort=price"
    second["url"] = "https://demo.test/api/v2/products?limit=20&page=2&sort=price"
    second["auth"] = []
    second["status"] = 429
    beh2 = analyze_behavior({"title": "variants", "endpoints": [base, second]})
    pv = next(v for v in beh2["parameter_variants"] if v.get("endpoint_path") == "/api/v2/products")
    assert pv["label"] == "Inferred"
    assert "sort" in pv["sometimes_present"] and "limit" in pv["always_present"]
    assert any(d["field"] == "status" for d in beh2["state_differences"])
    assert beh2["auth_differences"] and beh2["auth_differences"][0]["label"] == "Observed"
    kinds = {f["kind"] for f in beh2["findings"]}
    assert {"parameter-variant", "state-difference", "auth-difference"} <= kinds

    cmp_ = compare_endpoints(base, second)
    assert "sort" in cmp_["query_params"]["only_in_b"] and cmp_["status"] == {"a": 200, "b": 429}


def test_response_to_request_chain_detected():
    har = json.dumps({"log": {"entries": [
        {"request": {"method": "POST", "url": "https://demo.test/api/orders", "headers": [],
                     "postData": {"text": json.dumps({"sku": "A1", "qty": 1})}},
         "response": {"status": 201, "headers": [], "content": {"text": json.dumps({"order_id": 4242, "status": "created"})}}},
        {"request": {"method": "GET", "url": "https://demo.test/api/orders/4242", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"text": json.dumps({"order_id": 4242, "status": "paid"})}}},
    ]}})
    inv = investigate("api", title="Chain", data=har, authorized=True)
    beh = analyze_behavior(inv)
    chains = beh["response_to_request_chains"]
    assert any(c["from"] == "POST /api/orders" and c["to"] == "GET /api/orders/{id}" for c in chains)
    assert all(c["label"] == "Inferred" and c["refs"] for c in chains)
    g = relationship_graph(inv)
    rels = {e["relation"] for e in g["edges"]}
    assert "response_to_request" in rels


def test_relationship_graph_labelled_and_shaped():
    inv = har_inv()
    g = relationship_graph(inv)
    assert g["nodes"] and g["edges"]
    assert all(e["relation"] and e["label"] in ("Observed", "Inferred") and e["refs"] for e in g["edges"])
    rels = {e["relation"] for e in g["edges"]}
    assert "parent_child_path" in rels and "references_resource" in rels
    assert g["counts"]["edges"] == len(g["edges"]) and g["fingerprint"]

    # shared params + auth + common schema + version variants on a synthetic set
    eps = [
        {"method": "GET", "path": "/v1/items", "url": "https://x.test/v1/items?limit=10&page=1", "query": "limit=10&page=1",
         "auth": ["Authorization header (value redacted)"], "resSchema": {"items": ["integer"], "total": "integer"}, "evidence": "Observed"},
        {"method": "GET", "path": "/v1/orders", "url": "https://x.test/v1/orders?limit=5", "query": "limit=5",
         "auth": ["Authorization header (value redacted)"], "resSchema": {"items": ["integer"], "total": "integer"}, "evidence": "Observed"},
        {"method": "GET", "path": "/v2/orders", "url": "https://x.test/v2/orders", "query": "", "auth": [], "resSchema": None, "evidence": "Observed"},
    ]
    g2 = relationship_graph({"title": "synth", "endpoints": eps})
    rels2 = {e["relation"] for e in g2["edges"]}
    assert {"shares_parameter", "pagination_chain", "auth_dependency", "common_schema", "version_variant"} <= rels2


# ------------------------------------------------------------------ website intel
def test_siteintel_html_parsing_forms_nav_routes():
    html = """
    <html><body>
      <nav><a href="/products">Products</a><a href="/docs#/guides">Guides</a></nav>
      <a href="https://other.test/x">External</a>
      <a href="mailto:a@b.test">Mail</a>
      <form id="search" method="get" action="/search">
        <input name="q" type="text" required><button type="submit">Go</button>
      </form>
      <form id="checkout-form" method="post" action="/api/checkout">
        <input name="email" type="email" required><input name="card" type="text">
        <select name="plan"></select><textarea name="note"></textarea>
      </form>
      <script>const routes = [{ path: "/dashboard" }, { path: "/settings/profile" }];
        fetch("/api/v2/cart"); const a = "/graphql";</script>
    </body></html>
    """
    intel = parse_html_intel(html, "https://shop.test/home", "shop.test")
    assert len(intel["forms"]) == 2
    search, checkout = intel["forms"]
    assert search["method"] == "get" and search["state_changing"] is False and search["field_count"] == 1
    assert checkout["method"] == "post" and checkout["state_changing"] is True and checkout["has_password"] is False
    assert checkout["action_url"] == "https://shop.test/api/checkout"
    assert {f["name"] for f in checkout["fields"]} == {"email", "card", "plan", "note"}
    nav_hrefs = {l["href"] for l in intel["nav_links"]}
    assert "https://shop.test/products" in nav_hrefs and "https://shop.test/docs#/guides" in nav_hrefs
    assert all("other.test" not in h for h in nav_hrefs)
    assert intel["external_links"] and intel["external_links"][0]["href"] == "https://other.test/x"
    assert "/dashboard" in intel["client_routes"] and "/settings/profile" in intel["client_routes"]
    assert "#/guides" in intel["client_routes"]
    assert "/api/v2/cart" in intel["inline_endpoints"] and "/api/checkout" in intel["inline_endpoints"]
    assert intel["label"].startswith("Observed")


def test_siteintel_sitemap_and_page_endpoint_analysis():
    robots = "User-agent: *\nDisallow: /admin\nSitemap: https://shop.test/sitemap.xml\n"
    sitemap = """<?xml version="1.0"?><urlset>
      <url><loc>https://shop.test/</loc></url><url><loc>https://shop.test/products</loc></url>
      <url><loc>https://evil.test/phish</loc></url></urlset>"""
    fetched = []

    def fetcher(url):
        fetched.append(url)
        if url.endswith("/robots.txt"):
            return 200, robots
        if url.endswith("/sitemap.xml"):
            return 200, sitemap
        return 404, ""

    sm = discover_sitemap("https://shop.test/start", fetcher=fetcher)
    assert sm["robots_sitemaps"] == ["https://shop.test/sitemap.xml"]
    assert sm["sitemap_urls"] == ["https://shop.test/", "https://shop.test/products"]  # off-host excluded
    assert sm["label"].startswith("Observed") and sm["count"] == 2
    assert "https://shop.test/robots.txt" in fetched

    sm_missing = discover_sitemap("https://nosite.test/", fetcher=lambda u: (404, ""))
    assert sm_missing["count"] == 0 and sm_missing["label"] == "Unverified"

    pages = [{"url": "https://shop.test/products", "links": ["https://shop.test/api/v2/products/101"]},
             {"url": "https://shop.test/", "links": []}]
    endpoints = [
        {"method": "GET", "path": "/api/v2/products", "url": "https://shop.test/api/v2/products?limit=20", "status": 200},
        {"method": "GET", "path": "/products", "url": "https://shop.test/products", "status": 200},
    ]
    intel = analyze_pages(pages, endpoints, "https://shop.test/")
    rels = {(r["page"], r["endpoint"], r["relation"]) for r in intel["page_endpoint_relations"]}
    assert ("https://shop.test/products", "GET /products", "page_url_is_endpoint") in rels
    assert any(r["relation"] == "page_associated_call" and r["label"] == "Inferred" for r in intel["page_endpoint_relations"])
    assert any(r["relation"] == "links_to_endpoint_path" for r in intel["page_endpoint_relations"])
    assert intel["counts"]["page_endpoint_relations"] == len(intel["page_endpoint_relations"])
    assert len(forms_evidence({"forms": [{"page": "p", "method": "post", "action_url": "https://x/a", "fields": [{"name": "a"}], "state_changing": True}]})) == 1


def test_approved_probe_is_head_only():
    seen = []
    out = probe_form_actions(["https://shop.test/api/checkout", "https://shop.test/api/search"],
                             fetcher=lambda u: (seen.append(u) or 204))
    assert out["method"] == "HEAD" and out["count"] == 2
    assert all(r["label"] == "Observed" and r["reachable"] for r in out["results"])
    assert seen == ["https://shop.test/api/checkout", "https://shop.test/api/search"]
    down = probe_form_actions(["https://shop.test/x"], fetcher=lambda u: None)
    assert down["results"][0]["label"] == "Unverified" and down["results"][0]["reachable"] is None


# ------------------------------------------------------------------ SDK reconstruction
def test_sdk_reconstruction_and_fixture_validation():
    inv = har_inv()
    res = reconstruct_sdk(inv)
    assert res["languages"] == ["python", "typescript", "go"]
    py = res["files"]["python"]
    assert {"client.py", "test_client.py", "README.md"} <= set(py)
    client = py["client.py"]
    for needle in ("class ReconstructedClient", "class MyriadAPIError", "RetryConfig", "_paginate",
                   "MYRIAD_ACCESS_TOKEN", "get_v2_products", "get_v2_products_item", "post_v2_orders", "get_v2_orders_item"):
        assert needle in client, needle
    assert "SECRETTOKEN123" not in json.dumps(res), "captured secrets must never leak into generated code"
    # fixture validation: every generated builder must match captured evidence; and it's real
    val = res["validation"]
    assert val["ok"] is True and val["validated"] == val["total"] == 4
    assert all(r["request_path"] == r["expected_path"] for r in val["results"])
    assert any(r["request_path"] == "/api/v2/products/101" for r in val["results"])

    ts = res["files"]["typescript"]["client.ts"]
    assert "export class ReconstructedClient" in ts and "MyriadAPIError" in ts and "paginate" in ts
    assert "export interface" in ts  # typed models from inferred schemas
    go = res["files"]["go"]["client.go"]
    assert "package reconstructed" in go and "func NewClient" in go and "MYRIAD_ACCESS_TOKEN" in go
    assert "Get_V2Products_item" in go.replace("GetV2ProductsItem", "Get_V2Products_item") or "products_item" in go.lower()

    # unverified endpoints are excluded by default and only included with explicit opt-in
    inv2 = json.loads(json.dumps(inv))
    inv2["endpoints"][0]["evidence"] = "Unverified"
    res2 = reconstruct_sdk(inv2)
    assert res2["manifest"]["excluded_count"] == 1 and res2["manifest"]["endpoint_count"] == 3
    assert "get_v2_products(" not in res2["files"]["python"]["client.py"]
    assert any("Unverified" in e["evidence"] for e in res2["excluded"])
    res3 = reconstruct_sdk(inv2, include_unverified=True)
    assert res3["manifest"]["endpoint_count"] == 4
    assert "UNVERIFIED endpoint (explicitly included): GET /api/v2/products" in res3["files"]["python"]["client.py"]
    with pytest.raises(ValueError):
        reconstruct_sdk(inv, languages=("cobol",))

    # validator must catch a broken builder (no rubber-stamping)
    broken = {"client.py": py["client.py"].replace('self._request(\'GET\', \'/api/v2/orders/1\'', 'self._request(\'GET\', \'/api/v2/wrong/1\'').replace(
        '"/api/v2/orders/{id}"', '"/api/v2/wrong/{id}"').replace("f'/api/v2/orders/{id}'", "f'/api/v2/wrong/{id}'")}
    bad = validate_python_fixtures(broken, inv, inv["endpoints"])
    assert bad["ok"] is False and bad["validated"] < bad["total"]


def test_agent_reconstruction_lab_verified_capabilities_only():
    cfg = json.dumps({
        "name": "hermes-shop-agent", "provider": "anthropic",
        "tools": [{"type": "function", "function": {"name": "get_order", "description": "Fetch an order",
                                                    "parameters": {"type": "object", "properties": {"id": {"type": "integer"}}}}}],
        "mcpServers": {"orders": {"command": "python", "args": ["-m", "orders_mcp"]}},
    })
    inv = investigate("agent", title="Agent", data=cfg)
    lab = build_agent_lab(inv)
    assert lab["tool_count"] >= 1
    declared = {t["name"] for t in lab["tools"]}
    assert "get_order" in declared
    assert all(lab["capability_labels"][n] == "Observed" for n in declared)
    assert lab["non_claims"] and any("proprietary" in n.lower() for n in lab["non_claims"])
    # adapters derive strictly from declared tools
    adapter_names = {t["function"]["name"] for t in lab["adapters"]["openai_tools"]}
    assert adapter_names == declared
    assert {t["name"] for t in lab["adapters"]["claude_tools"]} == declared
    assert lab["adapters"]["mcp_server_config"]["mcpServers"]
    # an investigation with no tools yields an empty lab — nothing invented
    empty = build_agent_lab({"title": "nothing", "endpoints": []})
    assert empty["tool_count"] == 0 and empty["adapters"]["openai_tools"] == []


# ------------------------------------------------------------------ memory + monitoring
def test_memory_persistence_and_invalidation(tmp_path):
    path = str(tmp_path / "mem.db")
    inv = har_inv()
    m1 = Memory(path)
    out = m1.absorb_investigation("shop-project", inv)
    assert out["absorbed"] >= 4 and out["invalidated"] == []
    facts = m1.recall("shop-project")
    assert any(f["key"] == "endpoint:GET /api/v2/products" for f in facts)
    assert all(f["label"] in ("Observed", "Inferred") for f in facts)
    assert m1.recall("other-project") == []          # project-scoped

    # persistence across instances
    m2 = Memory(path)
    assert len(m2.recall("shop-project")) == len(facts)
    m2.record_failure("shop-project", "active-probe", "timeout")
    m2.ask_question("shop-project", "Does POST /orders require CSRF?")
    assert m2.failures("shop-project")[0]["what"] == "active-probe"
    assert [q["question"] for q in m2.open_questions("shop-project")] == ["Does POST /orders require CSRF?"]
    assert m2.resolve_question("shop-project", "Does POST /orders require CSRF?") is True
    assert m2.open_questions("shop-project") == []

    # schema changes -> stale fact invalidated (labelled, not silently dropped)
    inv2 = json.loads(json.dumps(inv))
    for e in inv2["endpoints"]:
        if e["path"] == "/api/v2/products" and isinstance(e.get("resSchema"), dict):
            e["resSchema"]["new_field"] = "string"
    inv2["id"] = "inv-newer"
    out2 = m2.absorb_investigation("shop-project", inv2)
    assert any(i["key"] == "endpoint:GET /api/v2/products" and i["label"] == "Inferred" for i in out2["invalidated"])
    assert m2.forget("shop-project", "endpoint:GET /api/v2/products") is True
    assert all(f["key"] != "endpoint:GET /api/v2/products" for f in m2.recall("shop-project"))


def test_monitoring_diff():
    a = har_inv()
    b = json.loads(json.dumps(a))
    b["id"] = "inv-b"
    b["title"] = "Shop (later)"
    b["endpoints"] = [e for e in b["endpoints"] if e["path"] != "/api/v2/products/{id}"]
    for e in b["endpoints"]:
        if e["path"] == "/api/v2/orders" and isinstance(e.get("resSchema"), dict):
            e["resSchema"]["status"] = "string"
            e["auth"] = []  # was Cookie/session → auth mechanism changed
        if e["path"] == "/api/v2/orders/{id}":
            e["status"] = 410
    b["endpoints"].append({"method": "DELETE", "path": "/api/v2/cart", "status": 204, "evidence": "Observed", "auth": [], "resSchema": None})
    diff = compare_snapshot(a, b)
    assert diff["removed_endpoints"] == ["GET /api/v2/products/{id}"]
    assert diff["added_endpoints"] == ["DELETE /api/v2/cart"]
    assert diff["changed_schemas"] == ["POST /api/v2/orders"]
    assert any(c["endpoint"] == "GET /api/v2/orders/{id}" and c["was"] == 404 and c["now"] == 410 for c in diff["changed_status"])
    assert diff["changed_auth"] and diff["fingerprint"]
    assert "not proof of removal" in diff["labels"]
    again = compare_snapshot(a, b)
    assert again["fingerprint"] == diff["fingerprint"], "monitoring diff must be reproducible"


# ------------------------------------------------------------------ reports
def test_report_structure_and_labels():
    inv = har_inv()
    rep = build_report(inv)
    md, st = rep["markdown"], rep["structured"]
    for section in ("# Investigation report", "## 1. Scope", "## 4. Observed findings", "## 5. Inferred findings",
                    "## 6. Hypothesized", "## 7. Endpoint inventory", "## 8. Behavioural analysis",
                    "## 9. API relationships", "## 10. Authentication", "## 13. Limitations", "## 14. Reproduction"):
        assert section in md, section
    assert st["summary"]["endpoints"] == 4
    assert st["findings"]["observed"] and all(f["refs"] is not None for f in st["findings"]["observed"])
    assert set(st["summary"]["evidence_by_label"]) == {"Observed", "Inferred", "Hypothesized", "Unverified"}
    assert st["reproduction"]["endpoint_fingerprint"] and st["fingerprint"]
    assert "SECRETTOKEN123" not in md and "SECRETTOKEN123" not in json.dumps(st)
    assert "Authorization header (value redacted)" in md, "captured auth must appear redacted, never raw"
    assert st["limitations"] and any("differential testing" in l for l in st["limitations"])
    assert any("Absence of an endpoint" in l for l in st["limitations"])

    # empty investigation: honest gaps, still well-formed
    empty = build_report({"title": "Nothing", "target_type": "api"})
    assert "No endpoints were observed" in empty["markdown"]
    assert empty["structured"]["summary"]["endpoints"] == 0

    # with a run attached, the transcript is included and incomplete tasks are visible
    run = {"id": "run-x", "status": "awaiting_approval", "target": "https://x.test",
           "tasks": [{"kind": "website-crawl", "investigator": "website-investigator", "state": "completed"},
                     {"kind": "active-probe", "investigator": "verification-investigator", "state": "needs_approval"}],
           "events": []}
    rep2 = build_report(inv, run=run)
    assert "Appendix A. Autonomous run" in rep2["markdown"] and "needs_approval" in rep2["markdown"]


# ------------------------------------------------------------------ API + MCP wiring
def test_phase4_api_routes(tmp_path, monkeypatch):
    import myriad_engine.app as appmod
    from fastapi.testclient import TestClient
    monkeypatch.setattr(appmod, "orchestrator", Orchestrator(str(tmp_path / "runs")))
    monkeypatch.setattr(appmod, "memory", Memory(str(tmp_path / "mem.db")))
    client = TestClient(appmod.app)

    assert client.get("/autonomous/specialists").json()["specialists"] == SPECIALISTS
    inv = client.post("/investigations/universal", json={
        "target_type": "api", "title": "API shop", "data": DEMO_HAR, "authorized": True}).json()
    assert inv["id"]
    # authorization is still enforced
    assert client.post("/investigations/universal", json={"target_type": "api", "data": DEMO_HAR, "authorized": False}).status_code == 403

    r = client.post("/autonomous/plan", json={"target_type": "api", "title": "Auto", "data": DEMO_HAR, "authorized": True})
    assert r.status_code == 200 and r.json()["status"] == "planned"
    assert client.post("/autonomous/plan", json={"target_type": "quantum"}).status_code == 400
    run_id = r.json()["id"]
    ex = client.post(f"/autonomous/runs/{run_id}/execute")
    assert ex.status_code == 200 and ex.json()["status"] == "complete"
    assert any(x["id"] == run_id for x in client.get("/autonomous/runs").json())
    assert client.get(f"/autonomous/runs/{run_id}").json()["status"] == "complete"
    assert client.get("/autonomous/runs/nope").status_code == 404
    assert client.post("/autonomous/runs/nope/execute").status_code == 404
    assert client.post(f"/autonomous/runs/{run_id}/approve", json={"task_id": ex.json()["tasks"][0]["id"], "approve": True}).status_code == 400
    # cancel is recorded
    r2 = client.post("/autonomous/plan", json={"target_type": "api", "title": "Auto 2", "data": DEMO_HAR, "authorized": True}).json()
    assert client.post(f"/autonomous/runs/{r2['id']}/cancel").json()["status"] == "cancelled"
    assert client.post(f"/autonomous/runs/{r2['id']}/resume").json()["status"] == "cancelled"

    # investigation artefacts
    beh = client.get(f"/investigations/{inv['id']}/behavior").json()
    assert beh["findings"]
    rel = client.get(f"/investigations/{inv['id']}/relationships").json()
    assert rel["edges"] and all(e["label"] in ("Observed", "Inferred") for e in rel["edges"])
    rep = client.get(f"/investigations/{inv['id']}/report").json()
    assert rep["markdown"].startswith("# Investigation report")
    assert "## 14. Reproduction" in client.get(f"/investigations/{inv['id']}/report/markdown").text
    sdk = client.post(f"/investigations/{inv['id']}/sdk/reconstruct", json={"languages": ["python"]}).json()
    assert sdk["validation"]["ok"] is True and "client.py" in sdk["files"]["python"]
    assert client.post(f"/investigations/{inv['id']}/sdk/reconstruct", json={"languages": ["cobol"]}).status_code == 400
    assert "non_claims" in client.get(f"/investigations/{inv['id']}/agent-lab").json()
    assert client.get("/investigations/missing/report").status_code == 404

    # memory API
    assert client.post("/memory/remember", json={"project": "p1", "key": "note:owner", "value": {"team": "core"}}).status_code == 200
    absorbed = client.post(f"/memory/p1/absorb/{inv['id']}").json()
    assert absorbed["absorbed"] >= 4
    mem = client.get("/memory/p1").json()
    assert any(f["key"] == "note:owner" for f in mem["facts"])
    assert client.post("/memory/p1/question", json={"question": "q?"}).json()["open_questions"]
    assert client.post("/memory/p1/resolve-question", json={"question": "q?"}).json()["resolved"] is True
    assert client.delete("/memory/p1/note:owner").json()["deleted"] is True

    # monitoring compare
    inv_b = client.post("/investigations/universal", json={
        "target_type": "api", "title": "API shop 2", "data": DEMO_HAR.replace("/api/v2/products/101", "/api/v2/products/202"), "authorized": True}).json()
    diff = client.post("/monitoring/compare", json={"a": inv["id"], "b": inv_b["id"]}).json()
    assert "added_endpoints" in diff and diff["fingerprint"]


def test_phase4_mcp_tools(tmp_path, monkeypatch):
    import myriad_mcp.__main__ as mcpmod
    monkeypatch.setenv("MYRIAD_RUNS_DIR", str(tmp_path / "mcp-runs"))
    mcpmod.store = mcpmod.Store(str(tmp_path / "mcp4.db"))
    names = {t["name"] for t in mcpmod.TOOLS}
    for new in ("myriad_autonomous_plan", "myriad_autonomous_execute", "myriad_autonomous_resume",
                "myriad_autonomous_cancel", "myriad_autonomous_approve", "myriad_list_runs",
                "myriad_get_behavior", "myriad_get_relationships", "myriad_get_report",
                "myriad_reconstruct_sdk", "myriad_agent_reconstruction_lab",
                "myriad_memory_remember", "myriad_memory_recall", "myriad_memory_absorb", "myriad_monitoring_compare"):
        assert new in names, new
    assert len(names) == 57  # 40 Phase 1-4 + 17 Phase 5 tools

    inv = mcpmod.call_tool("myriad_universal_investigate", {"target_type": "api", "title": "MCP shop", "data": DEMO_HAR, "authorized": True})
    assert mcpmod.call_tool("myriad_get_behavior", {"id": inv["id"]})["findings"]
    assert mcpmod.call_tool("myriad_get_relationships", {"id": inv["id"]})["edges"]
    assert "## 9. API relationships" in mcpmod.call_tool("myriad_get_report", {"id": inv["id"]})["markdown"]
    sdk = mcpmod.call_tool("myriad_reconstruct_sdk", {"id": inv["id"], "languages": ["python"]})
    assert sdk["validation"]["ok"] is True
    assert "non_claims" in mcpmod.call_tool("myriad_agent_reconstruction_lab", {"id": inv["id"]})

    plan = mcpmod.call_tool("myriad_autonomous_plan", {"target_type": "api", "title": "MCP auto", "data": DEMO_HAR, "authorized": True})
    assert plan["status"] == "planned" and plan["tasks"]
    done = mcpmod.call_tool("myriad_autonomous_execute", {"run_id": plan["id"]})
    assert done["status"] == "complete"
    assert any(r["id"] == plan["id"] for r in mcpmod.call_tool("myriad_list_runs", {})["runs"])
    # approval gate through MCP: a website-target run has an approval-required task id listed
    wplan = mcpmod.call_tool("myriad_autonomous_plan", {"target_type": "website", "title": "site", "target": "https://x.test", "authorized": True})
    assert wplan["approval_required"], "website plans must expose approval-gated tasks"
    gate_id = wplan["approval_required"][0]
    with pytest.raises(ValueError):
        mcpmod.call_tool("myriad_autonomous_approve", {"run_id": wplan["id"], "task_id": "not-a-task"})
    approved = mcpmod.call_tool("myriad_autonomous_approve", {"run_id": wplan["id"], "task_id": gate_id, "approve": False})
    assert next(t for t in approved["tasks"] if t["id"] == gate_id)["state"] == "skipped"
    cancelled = mcpmod.call_tool("myriad_autonomous_cancel", {"run_id": wplan["id"]})
    assert cancelled["status"] == "cancelled"

    mcpmod.call_tool("myriad_memory_remember", {"project": "mcp-proj", "key": "k1", "value": 1})
    mcpmod.call_tool("myriad_memory_absorb", {"project": "mcp-proj", "id": inv["id"]})
    mem = mcpmod.call_tool("myriad_memory_recall", {"project": "mcp-proj"})
    assert any(f["key"] == "k1" for f in mem["facts"]) and any(f["key"].startswith("endpoint:") for f in mem["facts"])
    inv_b = mcpmod.call_tool("myriad_universal_investigate", {"target_type": "api", "title": "MCP shop 2", "data": DEMO_HAR, "authorized": True})
    assert "fingerprint" in mcpmod.call_tool("myriad_monitoring_compare", {"a": inv["id"], "b": inv_b["id"]})
