"""MYRIAD CLI.

Usage (from backend/):
  python -m myriad_engine.cli health
  python -m myriad_engine.cli import har.json --title "Shop API" --authorize
  python -m myriad_engine.cli website https://example.com --authorize [--pages 3]
  python -m myriad_engine.cli repo https://github.com/owner/repo
  python -m myriad_engine.cli list | show <id> | export <id> openapi|postman|markdown|har
  python -m myriad_engine.cli code <id> Python [--path /api/v2/products]
  python -m myriad_engine.cli mitm status|start|stop|import [file]
  python -m myriad_engine.cli serve          # FastAPI on 127.0.0.1:8731
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .codegen import generate
from .engine import parse_import, uid
from .exports import har_of, to_markdown, to_openapi, to_postman
from .github import analyze_github_url, analyze_local_path
from .mitm import MitmCapture, flows_file_to_har, mitmproxy_available
from .store import Store
from .website import investigate_website, playwright_available


def _now() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="myriad", description="MYRIAD — GET API universal reverse engineering engine")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("health")
    pi = sub.add_parser("import"); pi.add_argument("file"); pi.add_argument("--title", default="Imported investigation")
    pi.add_argument("--kind", default="REST API"); pi.add_argument("--target", default="")
    pi.add_argument("--authorize", action="store_true", help="Required: confirm you are authorized to inspect this evidence.")

    pw = sub.add_parser("website"); pw.add_argument("url"); pw.add_argument("--title", default="Website investigation")
    pw.add_argument("--pages", type=int, default=3); pw.add_argument("--authorize", action="store_true")

    pr = sub.add_parser("repo"); pr.add_argument("target"); pr.add_argument("--title", default="Repository analysis")

    sub.add_parser("list")
    ps = sub.add_parser("show"); ps.add_argument("id")

    pe = sub.add_parser("export"); pe.add_argument("id"); pe.add_argument("format", choices=["openapi", "postman", "markdown", "har"])
    pe.add_argument("-o", "--output")

    pc = sub.add_parser("code"); pc.add_argument("id"); pc.add_argument("language")
    pc.add_argument("--path"); pc.add_argument("--base-url", default="")

    pm = sub.add_parser("mitm"); pm.add_argument("action", choices=["status", "start", "stop", "import"])
    pm.add_argument("target", nargs="?", default="data/capture.mitm"); pm.add_argument("--port", type=int, default=8080)

    sub.add_parser("serve")

    # ---- Phase 3 ----
    pu = sub.add_parser("investigate")
    pu.add_argument("--type", dest="target_type", default="api",
                    choices=["api", "website", "repository", "agent", "mcp-server", "protocol", "browser-extension", "mobile-traffic", "desktop-traffic"])
    pu.add_argument("--title", default="Investigation")
    pu.add_argument("--data-file")
    pu.add_argument("--target", default="")
    pu.add_argument("--path", default="")
    pu.add_argument("--pages", type=int, default=3)
    pu.add_argument("--authorize", action="store_true")

    sub.add_parser("targets")
    sub.add_parser("plugins")
    pg = sub.add_parser("graph"); pg.add_argument("id")
    pa = sub.add_parser("ask"); pa.add_argument("question"); pa.add_argument("--id")
    pcmp = sub.add_parser("compare"); pcmp.add_argument("a"); pcmp.add_argument("b")
    pexp = sub.add_parser("experiments"); pexp.add_argument("id")
    pdrift = sub.add_parser("drift"); pdrift.add_argument("a"); pdrift.add_argument("b")
    prep = sub.add_parser("repro"); prep.add_argument("id")

    # ---- Phase 4 ----
    prun = sub.add_parser("run")
    prun.add_argument("--type", dest="target_type", default="api",
                      choices=["api", "website", "repository", "agent", "mcp-server", "protocol", "browser-extension", "mobile-traffic", "desktop-traffic"])
    prun.add_argument("--title", default="")
    prun.add_argument("--data-file")
    prun.add_argument("--target", default="")
    prun.add_argument("--path", default="")
    prun.add_argument("--pages", type=int, default=3)
    prun.add_argument("--authorize", action="store_true")
    prun.add_argument("--execute", action="store_true", help="Execute the plan immediately after creating it.")
    sub.add_parser("runs")
    pres = sub.add_parser("resume"); pres.add_argument("run_id")
    pcan = sub.add_parser("cancel"); pcan.add_argument("run_id")
    pap = sub.add_parser("approve"); pap.add_argument("run_id"); pap.add_argument("task_id")
    pap.add_argument("--reject", action="store_true")
    pbeh = sub.add_parser("behavior"); pbeh.add_argument("id")
    prel = sub.add_parser("relationships"); prel.add_argument("id")
    prep2 = sub.add_parser("report"); prep2.add_argument("id"); prep2.add_argument("-o", "--output")
    psdk = sub.add_parser("sdk"); psdk.add_argument("id")
    psdk.add_argument("--langs", default="python,typescript,go")
    psdk.add_argument("--base-url", default="")
    psdk.add_argument("--include-unverified", action="store_true")
    psdk.add_argument("-o", "--output")
    plab = sub.add_parser("agent-lab"); plab.add_argument("id")
    pmem = sub.add_parser("memory")
    pmem.add_argument("action", choices=["recall", "remember", "absorb", "forget", "question", "resolve"])
    pmem.add_argument("project")
    pmem.add_argument("key", nargs="?", default="")
    pmem.add_argument("--value", default="")
    pmem.add_argument("--kind", default="fact")
    pmem.add_argument("--label", default="Observed")
    pmon = sub.add_parser("monitor"); pmon.add_argument("a"); pmon.add_argument("b")

    # ---- Phase 5 ----
    pct = sub.add_parser("contracts"); pct.add_argument("id"); pct.add_argument("--include-unverified", action="store_true")
    pcp = sub.add_parser("compat"); pcp.add_argument("id"); pcp.add_argument("--include-unverified", action="store_true")
    pcp.add_argument("-o", "--output", help="write compat_impl.py, test_compat_impl.py and README.md to this directory")
    pwf = sub.add_parser("workflows"); pwf.add_argument("id"); pwf.add_argument("--diagram", action="store_true")
    pdf = sub.add_parser("diff"); pdf.add_argument("a"); pdf.add_argument("b")
    pfx = sub.add_parser("fixtures"); pfx.add_argument("id"); pfx.add_argument("--live", action="store_true")
    pfx.add_argument("--base-url", default=""); pfx.add_argument("--authorize", action="store_true")
    pfx.add_argument("--include-unverified", action="store_true")
    pad = sub.add_parser("adapter"); pad.add_argument("id"); pad.add_argument("kind"); pad.add_argument("language")
    pad.add_argument("--include-unverified", action="store_true"); pad.add_argument("-o", "--output")
    pia = sub.add_parser("integrate"); pia.add_argument("id"); pia.add_argument("--langs", default="python,typescript")
    pia.add_argument("--include-unverified", action="store_true"); pia.add_argument("--token-env", default="MYRIAD_ACCESS_TOKEN")
    pia.add_argument("--no-validate", action="store_true"); pia.add_argument("-o", "--output", required=True)
    pmk = sub.add_parser("marketplace")
    pmk.add_argument("action", choices=["validate", "publish", "search", "install", "list", "run", "remove"])
    pmk.add_argument("target", nargs="?", default="")
    pmk.add_argument("--id", dest="inv_id", default="", help="investigation id (for marketplace run)")
    pmk.add_argument("--version", default=None); pmk.add_argument("--author", default="")
    pmk.add_argument("--license", default="MIT"); pmk.add_argument("--tags", default="")
    pmk.add_argument("--allow", action="append", default=[])
    pmk.add_argument("--force", action="store_true"); pmk.add_argument("--compat", default=">=2.0.0,<4.0.0")
    pmk.add_argument("--compatible-only", action="store_true")

    args = p.parse_args(argv)
    store = Store()
    mitm = MitmCapture()

    if args.cmd == "health":
        from .ai import ai_enabled
        _print({"ok": True, "name": "MYRIAD — GET API", "version": __version__,
                "playwright": playwright_available(), "mitmproxy": mitmproxy_available(),
                "ai_provider_configured": ai_enabled(), "storage": store.path})
        return 0

    if args.cmd == "import":
        if not args.authorize:
            print("ERROR: pass --authorize (only inspect systems you own or are authorized to assess).", file=sys.stderr)
            return 2
        text = open(args.file, encoding="utf-8", errors="replace").read()
        parsed = parse_import(text)
        inv = {"id": uid(), "title": args.title, "kind": args.kind,
               "status": "Complete" if parsed["endpoints"] else "Needs evidence",
               "target": args.target, "created": _now(), "endpoints": parsed["endpoints"],
               "notes": parsed["notes"] + [f"File: {args.file}"], "repo": None, "source": "cli-import"}
        store.save_investigation(inv)
        _print({"id": inv["id"], "title": inv["title"], "endpoints": len(inv["endpoints"]), "status": inv["status"]})
        return 0

    if args.cmd == "website":
        if not args.authorize:
            print("ERROR: pass --authorize (you must own the site or be authorized to inspect it).", file=sys.stderr)
            return 2
        result = investigate_website(args.url, authorized=True, max_pages=args.pages)
        if result.get("error"):
            _print(result); return 1
        inv = {"id": uid(), "title": args.title, "kind": "Website", "status": "Complete",
               "target": args.url, "created": _now(), "endpoints": result["endpoints"],
               "notes": result["notes"], "pages": result["pages"], "source": "playwright-cli"}
        store.save_investigation(inv)
        _print({"id": inv["id"], "pages": len(result["pages"]), "endpoints": len(result["endpoints"])})
        return 0

    if args.cmd == "repo":
        analysis = analyze_local_path(args.target) if os.path.isdir(args.target) else analyze_github_url(args.target)
        _print(analysis)
        if analysis.get("error"):
            return 1
        inv = {"id": uid(), "title": args.title, "kind": "Repository", "status": "Complete",
               "target": args.target, "created": _now(), "endpoints": [],
               "notes": [analysis.get("evidence", "")], "repo_analysis": analysis, "source": "repository-cli"}
        store.save_investigation(inv)
        print(f"# saved investigation {inv['id']}", file=sys.stderr)
        return 0

    if args.cmd == "list":
        _print([{"id": i["id"], "title": i.get("title"), "kind": i.get("kind"), "status": i.get("status"),
                 "endpoints": len(i.get("endpoints", []))} for i in store.list_investigations()])
        return 0

    if args.cmd == "show":
        inv = store.get_investigation(args.id)
        _print(inv or {"error": "not found"}); return 0 if inv else 1

    if args.cmd == "export":
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        out = {"openapi": json.dumps(to_openapi(inv), indent=2), "postman": json.dumps(to_postman(inv), indent=2),
               "markdown": to_markdown(inv), "har": json.dumps(har_of(inv), indent=2)}[args.format]
        if args.output:
            open(args.output, "w", encoding="utf-8").write(out)
            print(f"wrote {args.output} ({len(out)} bytes)")
        else:
            print(out)
        return 0

    if args.cmd == "code":
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        ep = next((e for e in inv.get("endpoints", []) if e["path"] == args.path), None) \
            if args.path else (inv.get("endpoints") or [None])[0]
        if not ep:
            print("ERROR: no matching endpoint.", file=sys.stderr); return 1
        print(generate(args.language, ep, args.base_url))
        return 0

    if args.cmd == "mitm":
        if args.action == "status":
            _print({"package_available": mitmproxy_available(), **mitm.status()})
        elif args.action == "start":
            _print(mitm.start(port=args.port))
        elif args.action == "stop":
            _print(mitm.stop())
        elif args.action == "import":
            har = flows_file_to_har(args.target)
            _print({"entries": len(har.get("log", {}).get("entries", [])), "note": "import via `myriad import` on the HAR or the API /mitm/import-flows"})
        return 0

    if args.cmd == "serve":
        import uvicorn
        uvicorn.run("myriad_engine.app:app", host="127.0.0.1", port=8731, reload=False)
        return 0

    # ---- Phase 3 commands ----
    if args.cmd == "targets":
        from .universal import TARGETS
        _print(TARGETS); return 0

    if args.cmd == "plugins":
        from .plugins import discover_plugins
        import os as _os
        root = _os.environ.get("MYRIAD_PLUGINS_DIR", _os.path.join(_os.path.dirname(__file__), "..", "plugins"))
        _print(discover_plugins(root)); return 0

    if args.cmd == "investigate":
        from .universal import investigate as _univ
        data = open(args.data_file, encoding="utf-8", errors="replace").read() if args.data_file else ""
        try:
            result = _univ(args.target_type, title=args.title, data=data, target=args.target,
                           path=args.path, authorized=args.authorize, max_pages=args.pages)
        except PermissionError as exc:
            print(f"ERROR: {exc}", file=sys.stderr); return 2
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr); return 1
        store.save_investigation(result)
        _print({"id": result["id"], "target_type": result["target_type"], "status": result["status"],
                "endpoints": len(result.get("endpoints") or []), "evidence": len(result.get("evidence") or []),
                "graph_nodes": (result.get("graph") or {}).get("counts", {})})
        return 0

    if args.cmd == "graph":
        from .graph import build_graph
        inv = store.get_investigation(args.id)
        _print(inv.get("graph") or build_graph(inv) if inv else {"error": "not found"}); return 0 if inv else 1

    if args.cmd == "ask":
        from .assistant import ask as _ask
        _print(_ask(store.list_investigations(), args.question, investigation_id=args.id)); return 0

    if args.cmd == "compare":
        from .assistant import compare as _cmp
        _print(_cmp(store.list_investigations(), args.a, args.b)); return 0

    if args.cmd == "experiments":
        from .assistant import suggest_experiments
        inv = store.get_investigation(args.id)
        _print(suggest_experiments(inv) if inv else {"error": "not found"}); return 0 if inv else 1

    if args.cmd == "drift":
        from .testing import schema_drift
        a, b = store.get_investigation(args.a), store.get_investigation(args.b)
        if not a or not b:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        _print(schema_drift(a, b)); return 0

    if args.cmd == "repro":
        from .testing import reproducibility_manifest
        inv = store.get_investigation(args.id)
        _print(reproducibility_manifest(inv) if inv else {"error": "not found"}); return 0 if inv else 1

    # ---- Phase 4 commands ----
    if args.cmd in ("run", "runs", "resume", "cancel", "approve"):
        from .orchestrator import Orchestrator
        orch = Orchestrator()
        if args.cmd == "runs":
            _print(orch.list_runs()); return 0
        if args.cmd == "run":
            data = open(args.data_file, encoding="utf-8", errors="replace").read() if args.data_file else ""
            try:
                run = orch.plan(args.target_type, title=args.title, target=args.target, data=data,
                                path=args.path, authorized=args.authorize, max_pages=args.pages)
            except ValueError as exc:
                print(f"ERROR: {exc}", file=sys.stderr); return 1
            if args.execute:
                run = orch.execute(run["id"], store=store)
            _print({"run_id": run["id"], "status": run["status"], "tasks": len(run["tasks"]),
                    "completed": sum(1 for t in run["tasks"] if t["state"] == "completed"),
                    "approval_required": run.get("approval_required") or [],
                    "investigation_ids": run.get("investigation_ids") or [],
                    "events": run.get("events") or []})
            return 0
        try:
            if args.cmd == "resume":
                run = orch.resume(args.run_id, store=store)
            elif args.cmd == "cancel":
                run = orch.cancel(args.run_id)
            else:
                run = orch.approve(args.run_id, args.task_id, approve=not args.reject)
                if not args.reject:
                    run = orch.execute(args.run_id, store=store)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr); return 1
        _print({"run_id": run["id"], "status": run["status"],
                "tasks": [{"id": t["id"], "kind": t["kind"], "state": t["state"]} for t in run["tasks"]]})
        return 0

    if args.cmd == "behavior":
        from .behavior import analyze_behavior
        inv = store.get_investigation(args.id)
        _print(analyze_behavior(inv) if inv else {"error": "not found"}); return 0 if inv else 1

    if args.cmd == "relationships":
        from .behavior import relationship_graph
        inv = store.get_investigation(args.id)
        _print(relationship_graph(inv) if inv else {"error": "not found"}); return 0 if inv else 1

    if args.cmd == "report":
        from .reports import build_report
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        report = build_report(inv)
        inv["report"] = report
        store.save_investigation(inv)
        if args.output:
            open(args.output, "w", encoding="utf-8").write(report["markdown"])
            print(f"wrote {args.output} ({len(report['markdown'])} bytes)")
        else:
            print(report["markdown"])
        return 0

    if args.cmd == "sdk":
        from .sdk_recon import reconstruct_sdk
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        result = reconstruct_sdk(inv, languages=tuple(s.strip() for s in args.langs.split(",") if s.strip()),
                                 base_url=args.base_url, include_unverified=args.include_unverified)
        if args.output:
            payload = {"manifest": result["manifest"], "validation": result["validation"],
                       "files": result["files"], "excluded": result["excluded"]}
            open(args.output, "w", encoding="utf-8").write(json.dumps(payload, indent=2, default=str))
            print(f"wrote SDK package ({len(result['languages'])} language(s)) to {args.output}")
            _print({"languages": result["languages"], "validation_ok": (result["validation"] or {}).get("ok"),
                    "manifest": result["manifest"]})
        else:
            _print(result)
        return 0

    if args.cmd == "agent-lab":
        from .sdk_recon import build_agent_lab
        inv = store.get_investigation(args.id)
        _print(build_agent_lab(inv) if inv else {"error": "not found"}); return 0 if inv else 1

    if args.cmd == "memory":
        from .memory import Memory
        mem = Memory(store.path if store.path != ":memory:" else "data/myriad.db")
        if args.action == "recall":
            _print({"project": args.project, "facts": mem.recall(args.project),
                    "failures": mem.failures(args.project), "open_questions": mem.open_questions(args.project)})
        elif args.action == "remember":
            try:
                value = json.loads(args.value) if args.value else None
            except Exception:
                value = args.value
            _print(mem.remember(args.project, args.key, args.kind, value, label=args.label))
        elif args.action == "absorb":
            inv = store.get_investigation(args.key)
            if not inv:
                print("ERROR: investigation not found.", file=sys.stderr); return 1
            _print(mem.absorb_investigation(args.project, inv))
        elif args.action == "forget":
            _print({"deleted": mem.forget(args.project, args.key)})
        elif args.action == "question":
            mem.ask_question(args.project, args.key)
            _print({"open_questions": mem.open_questions(args.project)})
        elif args.action == "resolve":
            _print({"resolved": mem.resolve_question(args.project, args.key)})
        return 0

    if args.cmd == "monitor":
        from .memory import compare_snapshot
        a, b = store.get_investigation(args.a), store.get_investigation(args.b)
        if not a or not b:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        _print(compare_snapshot(a, b)); return 0

    if args.cmd == "contracts":
        from .compat import build_contracts
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        _print(build_contracts(inv, include_unverified=args.include_unverified)); return 0

    if args.cmd == "compat":
        from .compat import (generate_compatible_implementation, score_compatibility,
                             validate_implementation_against_fixtures)
        from .integration import write_integration
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        impl = generate_compatible_implementation(inv, include_unverified=args.include_unverified)
        validation = validate_implementation_against_fixtures(impl["files"], inv, include_unverified=args.include_unverified)
        scores = score_compatibility(inv, validation=validation, include_unverified=args.include_unverified)
        if args.output:
            write_integration(impl["files"], args.output)
        _print({"disclosure": impl["disclosure"], "supported": [s["operation"] for s in impl["supported"]],
                "unsupported": [u["operation"] for u in impl["unsupported"]],
                "unknown_count": len(impl["unknown"]),
                "validation": {"ok": validation.get("ok"), "passed": validation.get("passed"), "total": validation.get("total"),
                               "independent_tests": (validation.get("independent_tests") or {}).get("ok")},
                "scores": {k: {"score": d["score"], "verified": d["verified"], "inferred": d["inferred"],
                               "unsupported": d["unsupported"], "unknown": d["unknown"]} for k, d in scores["dimensions"].items()},
                "aggregate": scores["aggregate"], "files": sorted(impl["files"]) if args.output else None,
                "output": args.output})
        return 0 if validation.get("ok") else 1

    if args.cmd == "workflows":
        from .workflows import reconstruct_workflows
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        wf = reconstruct_workflows(inv)
        if args.diagram:
            for w in wf["workflows"]:
                print(f"## {w['id']} — {w['name']} ({w['label']})\n{w['diagram']}\n")
        else:
            _print(wf)
        return 0

    if args.cmd == "diff":
        from .difftest import differential_compare
        a, b = store.get_investigation(args.a), store.get_investigation(args.b)
        if not a or not b:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        _print(differential_compare(a, b)); return 0

    if args.cmd == "fixtures":
        from .compat import generate_compatible_implementation
        from .difftest import build_fixtures, replay_fixtures_live, replay_fixtures_offline
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        fixtures = build_fixtures(inv, include_unverified=args.include_unverified)["fixtures"]
        if args.live:
            if not args.authorize:
                print("ERROR: live fixture replay requires --authorize (only use systems you are authorized to assess).", file=sys.stderr)
                return 2
            try:
                _print(replay_fixtures_live(fixtures, args.base_url, authorized=True))
            except (PermissionError, ValueError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr); return 2
            return 0
        impl = generate_compatible_implementation(inv, include_unverified=args.include_unverified)
        ns: dict = {}
        exec(compile(impl["files"]["compat_impl.py"], "<myriad-compat-impl>", "exec"), ns)
        res = replay_fixtures_offline(fixtures, ns["CompatImplementation"]().handle)
        _print(res); return 0 if res["ok"] else 1

    if args.cmd == "adapter":
        from .adapters import generate_adapter
        from .integration import write_integration
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        try:
            res = generate_adapter(inv, args.kind, args.language, include_unverified=args.include_unverified)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr); return 2
        if args.output:
            write_integration(res["files"], args.output)
            _print({"kind": res["kind"], "language": res["language"], "operation_count": res["operation_count"],
                    "validation": (res["validation"] or {}).get("ok"), "output": args.output,
                    "files": sorted(res["files"]), "limitations": res["limitations"]})
        else:
            _print(res)
        return 0

    if args.cmd == "integrate":
        from .integration import build_integration, write_integration
        inv = store.get_investigation(args.id)
        if not inv:
            print("ERROR: investigation not found.", file=sys.stderr); return 1
        try:
            res = build_integration(inv, languages=tuple(s.strip() for s in args.langs.split(",") if s.strip()),
                                    include_unverified=args.include_unverified, token_env=args.token_env,
                                    validate=not args.no_validate)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr); return 2
        write_integration(res["files"], args.output)
        gt = (res["validation"] or {}).get("generated_tests") or {}
        _print({"name": res["name"], "file_count": res["file_count"], "output": args.output,
                "validation_ok": (res["validation"] or {}).get("ok"),
                "generated_tests": {"ok": gt.get("ok"), "report": gt.get("report")},
                "license": res["license"], "fingerprint": res["fingerprint"]})
        return 0 if (res["validation"] or {}).get("ok") else 1

    if args.cmd == "marketplace":
        from . import marketplace as mk
        if args.action == "validate":
            _print(mk.validate_plugin_dir(args.target)); return 0
        if args.action == "publish":
            tags = [t.strip() for t in args.tags.split(",") if t.strip()]
            res = mk.publish_plugin(args.target, author=args.author, license=args.license, tags=tags, myriad_compat=args.compat)
            _print(res); return 0 if res.get("ok") else 1
        if args.action == "search":
            _print(mk.search_plugins(args.target, compatible_only=args.compatible_only)); return 0
        if args.action == "install":
            res = mk.install_plugin(args.target, args.version, allow_permissions=args.allow, force=args.force)
            _print(res); return 0 if res.get("ok") else 1
        if args.action == "list":
            _print(mk.list_installed()); return 0
        if args.action == "remove":
            res = mk.uninstall_plugin(args.target)
            _print(res); return 0 if res.get("ok") else 1
        if args.action == "run":
            inv = store.get_investigation(args.inv_id) if args.inv_id else None
            if not inv:
                print("ERROR: --id <investigation_id> is required for marketplace run and the investigation must exist.", file=sys.stderr); return 2
            context = {"title": inv.get("title"), "endpoints": inv.get("endpoints") or [], "evidence": inv.get("evidence") or []}
            res = mk.run_installed_plugin(args.target, context, allow_permissions=args.allow, version=args.version)
            _print(res); return 0 if res.get("ok") else 1
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
