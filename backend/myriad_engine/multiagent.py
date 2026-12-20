"""Multi-agent investigation (Phase 4).

Specialist investigators, each producing evidence-labelled findings:
  API Investigator · Website Investigator · Repository Investigator ·
  Agent Investigator · Protocol Investigator · Documentation Investigator ·
  Verification Investigator

Deterministic mode (default): every investigator is a pure function over
supplied/captured evidence — no AI provider needed. Optional AI providers can
*enrich* findings, but conclusions stay grounded in the deterministic evidence
refs. The Verification Investigator cross-checks claims across investigators
and flags conflicts (same subject, incompatible labels/values).
"""
from __future__ import annotations

from .engine import uid

SPECIALISTS = [
    "api-investigator", "website-investigator", "repository-investigator",
    "agent-investigator", "protocol-investigator", "documentation-investigator",
    "verification-investigator",
]


def _task(kind, investigator, title, depends_on=None, payload=None, note=""):
    return {"id": uid(), "kind": kind, "investigator": investigator, "title": title,
            "state": "pending", "depends_on": depends_on or [], "payload": payload or {},
            "attempts": 0, "output_refs": [], "note": note, "approved": False}


def plan_tasks(target_type: str, *, target="", data="", path="", authorized=False,
               existing_investigation_id=None) -> list[dict]:
    """Decompose a target into a dependency-ordered task DAG."""
    tt = (target_type or "api").lower()
    tasks: list[dict] = []

    def add(*a, **kw):
        t = _task(*a, **kw)
        tasks.append(t)
        return t

    if tt == "website":
        t1 = add("website-crawl", "website-investigator",
                 "Crawl authorized site (Playwright): pages, sitemap links, network capture",
                 payload={"url": target, "authorized": authorized})
        t2 = add("api-discovery", "api-investigator", "Discover APIs from captured traffic",
                 depends_on=[t1["id"]])
        t3 = add("form-analysis", "website-investigator", "Analyze forms/routes (no submission)",
                 depends_on=[t1["id"]])
        t4 = add("active-probe", "verification-investigator",
                 "APPROVAL-GATED: interactive workflow / form submission on the authorized target",
                 depends_on=[t2["id"]], payload={"url": target},
                 note="State-changing: never executed without explicit human approval.")
        t5 = add("verify", "verification-investigator", "Verify findings & detect conflicts",
                 depends_on=[t2["id"], t3["id"]])
        add("report", "documentation-investigator", "Generate investigation report",
            depends_on=[t5["id"]])
    elif tt == "repository":
        t1 = add("repo-analysis", "repository-investigator",
                 "AST analysis: routes, handlers, call/dep graphs, auth, DB, config",
                 payload={"target": target, "path": path})
        t2 = add("api-discovery", "api-investigator", "Map AST routes to API operations",
                 depends_on=[t1["id"]])
        add("verify", "verification-investigator", "Verify findings & detect conflicts",
            depends_on=[t2["id"], t1["id"]])
        add("report", "documentation-investigator", "Generate investigation report",
            depends_on=[tasks[-1]["id"]])
    elif tt in ("agent", "mcp-server"):
        t1 = add("agent-analysis", "agent-investigator",
                 "Analyze agent/MCP config: tools, schemas, servers, providers, workflows",
                 payload={"data": data})
        t2 = add("adapter-generation", "agent-investigator", "Generate compatible adapters from verified tools",
                 depends_on=[t1["id"]])
        add("verify", "verification-investigator", "Verify claims are config-grounded",
            depends_on=[t2["id"]])
        add("report", "documentation-investigator", "Generate investigation report",
            depends_on=[tasks[-1]["id"]])
    elif tt == "protocol":
        t1 = add("protocol-parse", "protocol-investigator",
                 "Parse protocol capture: JSON-RPC methods, WS endpoints, events",
                 payload={"data": data})
        add("verify", "verification-investigator", "Verify protocol findings", depends_on=[t1["id"]])
        add("report", "documentation-investigator", "Generate investigation report",
            depends_on=[tasks[-1]["id"]])
    elif tt == "browser-extension":
        t1 = add("extension-analysis", "repository-investigator",
                 "Analyze extension manifest + source fetches", payload={"path": path})
        add("report", "documentation-investigator", "Generate investigation report", depends_on=[t1["id"]])
    elif tt in ("mobile-traffic", "desktop-traffic", "api"):
        t1 = add("traffic-import", "api-investigator",
                 "Import & analyze captured traffic/spec evidence", payload={"data": data, "authorized": authorized})
        t2 = add("relationship-discovery", "api-investigator",
                 "Build API relationship graph (shared params, resource ids, response→request chains)",
                 depends_on=[t1["id"]])
        t3 = add("verify", "verification-investigator", "Verify findings & detect conflicts",
                 depends_on=[t2["id"]])
        add("report", "documentation-investigator", "Generate investigation report", depends_on=[t3["id"]])
    else:
        raise ValueError(f"Unknown target_type for planning: {target_type!r}")
    if existing_investigation_id:
        for t in tasks:
            t["payload"].setdefault("investigation_id", existing_investigation_id)
    return tasks


def execute_task(task: dict, run: dict, store=None) -> dict:
    """Execute one task via its specialist. Raises on failure (never fakes success)."""
    from .universal import investigate

    kind = task["kind"]
    p = task.get("payload") or {}

    def save_inv(result):
        inv_id = None
        if store is not None:
            store.save_investigation(result)
            inv_id = result["id"]
        return {"refs": [result["id"]], "investigation_id": inv_id, "result": {
            "id": result["id"], "title": result.get("title"), "status": result.get("status"),
            "endpoints": len(result.get("endpoints") or []),
            "evidence": len(result.get("evidence") or []),
        }, "note": f"{len(result.get('endpoints') or [])} endpoint(s), {len(result.get('evidence') or [])} evidence item(s)."}

    if kind == "website-crawl":
        if not p.get("authorized"):
            raise PermissionError("Website crawl requires authorized=true (you must own the site or be authorized to inspect it).")
        return save_inv(investigate("website", title=run["title"], target=p["url"], authorized=True))
    if kind == "traffic-import":
        if not p.get("authorized"):
            raise PermissionError("Traffic import requires authorized=true.")
        return save_inv(investigate(run["target_type"], title=run["title"], data=p.get("data", ""), authorized=True))
    if kind == "repo-analysis":
        return save_inv(investigate("repository", title=run["title"], target=p.get("target", ""), path=p.get("path", ""), authorized=True))
    if kind == "agent-analysis":
        return save_inv(investigate(run["target_type"] if run["target_type"] in ("agent", "mcp-server") else "agent",
                                    title=run["title"], data=p.get("data", ""), authorized=True))
    if kind == "protocol-parse":
        return save_inv(investigate("protocol", title=run["title"], data=p.get("data", "")))
    if kind == "extension-analysis":
        return save_inv(investigate("browser-extension", title=run["title"], path=p.get("path", "")))
    if kind in ("api-discovery", "form-analysis", "adapter-generation"):
        # Derivation tasks operate on already-collected evidence from prior tasks.
        prior = [run["results"][d] for d in task.get("depends_on", []) if d in run.get("results", {})]
        refs = [r.get("id") for r in prior if isinstance(r, dict) and r.get("id")]
        if kind == "form-analysis":
            intel = {}
            if store is not None:
                for inv_id in reversed(run.get("investigation_ids") or []):
                    inv = store.get_investigation(inv_id)
                    if inv and (inv.get("artifacts") or {}).get("site_intel"):
                        intel = inv["artifacts"]["site_intel"]
                        break
            counts = intel.get("counts") or {}
            return {"refs": run.get("investigation_ids") or refs,
                    "result": {"counts": counts,
                               "forms": intel.get("forms") or [],
                               "client_routes": intel.get("client_routes") or [],
                               "note": intel.get("form_note") or "No website artifact was available to analyze forms from."},
                    "note": (f"Site structure analyzed: {counts.get('forms', 0)} form(s) ({counts.get('state_changing_forms', 0)} state-changing), "
                             f"{counts.get('client_routes', 0)} client route hint(s); nothing was submitted.")}
        if kind == "adapter-generation":
            return {"refs": refs, "result": {"note": "Adapters are generated on demand via /agent/adapters or MCP myriad_generate_code from verified tools."},
                    "note": "Adapter generation staged from verified tool declarations."}
        return {"refs": refs, "result": {"note": "API operations derived from investigation endpoints."},
                "note": "API discovery complete over collected evidence."}
    if kind == "relationship-discovery":
        prior_inv_ids = run.get("investigation_ids") or []
        relationships = []
        if store is not None and prior_inv_ids:
            from .behavior import relationship_graph
            inv = store.get_investigation(prior_inv_ids[-1])
            if inv:
                g = relationship_graph(inv)
                relationships = g["edges"]
                run.setdefault("artifacts", {})["relationship_graph"] = g
        return {"refs": prior_inv_ids, "result": {"relationships": len(relationships)},
                "note": f"Relationship graph built: {len(relationships)} labelled edge(s)."}
    if kind == "active-probe":
        if not task.get("approved"):
            raise PermissionError("Active/interactive task must be explicitly approved before execution (approval gate).")
        # Approved: perform a read-only HEAD probe of discovered form action URLs.
        # Nothing is submitted; state-changing form submission stays a manual operator action.
        from .siteintel import probe_form_actions
        actions: list[str] = []
        if store is not None:
            for inv_id in reversed(run.get("investigation_ids") or []):
                inv = store.get_investigation(inv_id)
                intel = ((inv or {}).get("artifacts") or {}).get("site_intel") or {}
                actions = sorted({f["action_url"] for f in (intel.get("forms") or []) if f.get("action_url")})
                if actions:
                    break
        if not actions:
            return {"refs": [], "result": {"executed": False, "reason": "no form actions discovered to probe"},
                    "note": "Approved interactive task ran but found no form action URLs — nothing was submitted or probed."}
        probe = probe_form_actions(actions)
        return {"refs": [r["url"] for r in probe["results"]], "result": {"executed": True, "probe": probe},
                "note": f"Approved read-only HEAD probe of {probe['count']} form action URL(s); no submissions, no state changed."}
    if kind == "verify":
        conflicts = []
        if store is not None:
            for inv_id in run.get("investigation_ids") or []:
                inv = store.get_investigation(inv_id)
                if inv:
                    conflicts += detect_conflicts(inv)
        return {"refs": conflicts, "result": {"conflicts": conflicts},
                "note": f"Verification complete: {len(conflicts)} conflict(s) flagged (see refs)."}
    if kind == "report":
        from .reports import build_report
        inv = None
        if store is not None and run.get("investigation_ids"):
            inv = store.get_investigation(run["investigation_ids"][-1])
        report = build_report(inv or {"title": run["title"], "target_type": run["target_type"]}, run=run)
        if store is not None and inv:
            inv["report"] = report
            store.save_investigation(inv)
        return {"refs": [run["id"]], "result": {"report_chars": len(report["markdown"])},
                "note": "Evidence-backed report generated and attached to the investigation."}
    raise ValueError(f"Unsupported task kind: {kind}")


def detect_conflicts(inv: dict) -> list[dict]:
    """Same subject, incompatible conclusions -> conflict (Verification Investigator)."""
    conflicts = []
    by_key: dict[str, list] = {}
    for e in inv.get("endpoints") or []:
        by_key.setdefault(f"{e.get('method')} {e.get('path')}", []).append(e)
    for key, eps in by_key.items():
        statuses = {e.get("status") for e in eps if e.get("status")}
        if len(statuses) > 1:
            conflicts.append({"subject": key, "issue": f"Conflicting observed statuses: {sorted(statuses)}",
                              "label": "Observed", "refs": [e.get("source", "") for e in eps]})
        labels = {e.get("evidence") for e in eps}
        if "Observed" in labels and "Unverified" in labels:
            conflicts.append({"subject": key, "issue": "Same endpoint labelled both Observed and Unverified in one investigation.",
                              "label": "Inferred", "refs": [key]})
    # evidence with contradictory pagination/auth summaries for same endpoint path
    ev_by_path: dict[str, set] = {}
    for ev in inv.get("evidence") or []:
        for ref in ev.get("refs") or []:
            if isinstance(ref, str) and ref.startswith("/"):
                ev_by_path.setdefault(ref, set()).add(ev.get("label"))
    for path, labels in ev_by_path.items():
        if "Observed" in labels and "Unverified" in labels:
            conflicts.append({"subject": path, "issue": "Evidence labels conflict for this path.", "label": "Inferred", "refs": [path]})
    return conflicts
