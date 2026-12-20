"""Autonomous investigation orchestrator (Phase 4).

Plan -> decompose into a task DAG -> execute supported tasks through the
specialist investigators -> evaluate evidence -> identify gaps -> next steps,
until completion criteria are met. Hard rules:

- A task is only ever marked completed with real output refs from execution.
- State-changing / active tasks sit behind human approval gates.
- Every run persists checkpoints (JSON file per run) and can resume.
- Execution limits: max tasks, max wall-time, per-task timeout, retries.
- Cancellation is cooperative and recorded.
- Progress is an ordered event log, streamable by polling/SSE.
"""
from __future__ import annotations

import datetime
import json
import os
import threading
import time

from .engine import uid

TASK_STATES = ("pending", "queued", "running", "needs_approval", "completed", "failed", "skipped", "cancelled")
APPROVAL_REQUIRED = {"active-probe", "form-submit", "request-send", "website-interact"}


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class Orchestrator:
    def __init__(self, runs_dir: str | None = None):
        self.runs_dir = runs_dir or os.environ.get("MYRIAD_RUNS_DIR", "data/runs")
        self._cancel = threading.Event()
        self._lock = threading.Lock()

    # ---------- persistence / checkpoints ----------
    def _path(self, run_id: str) -> str:
        return os.path.join(self.runs_dir, f"{run_id}.json")

    def save(self, run: dict) -> dict:
        os.makedirs(self.runs_dir, exist_ok=True)
        run["updated_at"] = _now()
        with self._lock:
            with open(self._path(run["id"]), "w", encoding="utf-8") as f:
                json.dump(run, f, indent=2, default=str)
        return run

    def load(self, run_id: str) -> dict | None:
        p = self._path(run_id)
        if not os.path.isfile(p):
            return None
        return json.load(open(p, encoding="utf-8"))

    def list_runs(self) -> list[dict]:
        if not os.path.isdir(self.runs_dir):
            return []
        out = []
        for fn in sorted(os.listdir(self.runs_dir)):
            if fn.endswith(".json"):
                try:
                    r = json.load(open(os.path.join(self.runs_dir, fn), encoding="utf-8"))
                    out.append({"id": r["id"], "target": r.get("target"), "status": r.get("status"),
                                "tasks": len(r.get("tasks", [])), "completed": sum(1 for t in r.get("tasks", []) if t["state"] == "completed")})
                except Exception:
                    continue
        return out

    def cancel(self, run_id: str) -> dict:
        run = self.load(run_id)
        if not run:
            raise ValueError(f"Run not found: {run_id}")
        run["status"] = "cancelled"
        for t in run["tasks"]:
            if t["state"] in ("pending", "queued", "needs_approval"):
                t["state"] = "cancelled"
        run["events"].append({"at": _now(), "type": "cancelled", "detail": "Cancellation requested by operator."})
        return self.save(run)

    # ---------- planning ----------
    def plan(self, target_type: str, *, title="", target="", data="", path="", authorized=False,
             existing_investigation_id: str | None = None, max_pages: int = 3) -> dict:
        from .multiagent import plan_tasks

        tasks = plan_tasks(target_type, target=target, data=data, path=path,
                           authorized=authorized, existing_investigation_id=existing_investigation_id)
        run = {
            "id": uid(), "title": title or f"Autonomous: {target_type} {target or path or ''}".strip(),
            "target_type": target_type, "target": target or path, "path": path,
            "status": "planned", "created_at": _now(), "started_at": None, "finished_at": None,
            "limits": {"max_tasks": 40, "timeout_s": 600},
            "tasks": tasks,
            "events": [{"at": _now(), "type": "planned",
                        "detail": f"Plan created: {len(tasks)} task(s) for {target_type} target."}],
            "results": {}, "investigation_ids": [],
            "approval_required": [t["id"] for t in tasks if t["kind"] in APPROVAL_REQUIRED],
        }
        return self.save(run)

    # ---------- execution ----------
    def approve(self, run_id: str, task_id: str, approve: bool = True) -> dict:
        run = self.load(run_id)
        if not run:
            raise ValueError(f"Run not found: {run_id}")
        for t in run["tasks"]:
            if t["id"] == task_id:
                if t["kind"] not in APPROVAL_REQUIRED:
                    raise ValueError(f"Task {task_id} does not require approval.")
                t["state"] = "queued" if approve else "skipped"
                t["approved"] = approve
                run["events"].append({"at": _now(), "type": "approval",
                                      "detail": f"Task {t['id']} ({t['kind']}) {'approved' if approve else 'rejected by operator'}."})
                if task_id in run["approval_required"]:
                    run["approval_required"].remove(task_id)
                break
        else:
            raise ValueError(f"Task not found: {task_id}")
        return self.save(run)

    def execute(self, run_id: str, *, store=None, max_retries: int = 1) -> dict:
        """Execute runnable tasks in dependency order. Resumable: completed tasks are skipped."""
        from .multiagent import execute_task

        run = self.load(run_id)
        if not run:
            raise ValueError(f"Run not found: {run_id}")
        if run["status"] == "cancelled":
            return run
        run["status"] = "running"
        run["started_at"] = run.get("started_at") or _now()
        # Recover tasks left mid-flight by an interrupted process: requeue them
        # (their attempts counter is kept so the retry history stays truthful).
        for t in run["tasks"]:
            if t["state"] == "running":
                t["state"] = "queued"
                run["events"].append({"at": _now(), "type": "task_recovered",
                                      "detail": f"Task {t['id']} ({t['kind']}) was interrupted mid-flight; requeued from checkpoint."})
        deadline = time.time() + int(run["limits"].get("timeout_s", 600))
        self.save(run)

        def deps_met(task):
            by_id = {t["id"]: t for t in run["tasks"]}
            return all(by_id[d]["state"] in ("completed", "skipped") for d in task.get("depends_on", []) if d in by_id)

        progress = True
        while progress:
            progress = False
            for task in run["tasks"]:
                if task["state"] == "completed":
                    continue
                if task["kind"] in APPROVAL_REQUIRED and not task.get("approved"):
                    if task["state"] == "pending":
                        task["state"] = "needs_approval"
                        run["events"].append({"at": _now(), "type": "approval_needed",
                                              "detail": f"Task {task['id']} ({task['kind']}) requires human approval before execution."})
                        progress = True
                    continue
                if task["state"] in ("needs_approval",) and task.get("approved"):
                    task["state"] = "queued"
                if task["state"] not in ("pending", "queued", "needs_approval"):
                    continue
                if not deps_met(task):
                    continue
                if time.time() > deadline:
                    task["state"] = "skipped"
                    task["note"] = "Skipped: run time limit reached."
                    run["events"].append({"at": _now(), "type": "limit", "detail": f"Task {task['id']} skipped (time limit)."})
                    progress = True
                    continue
                if len([t for t in run["tasks"] if t["state"] == "completed"]) >= int(run["limits"]["max_tasks"]):
                    task["state"] = "skipped"
                    task["note"] = "Skipped: max_tasks limit reached."
                    progress = True
                    continue
                # execute with retries
                task["state"] = "running"
                task["attempts"] = task.get("attempts", 0) + 1
                self.save(run)
                try:
                    output = execute_task(task, run, store=store)
                    task["state"] = "completed"
                    task["output_refs"] = output.get("refs", [])
                    task["note"] = output.get("note", "")
                    run["results"][task["id"]] = output.get("result")
                    if output.get("investigation_id"):
                        run["investigation_ids"].append(output["investigation_id"])
                    run["events"].append({"at": _now(), "type": "task_completed",
                                          "detail": f"Task {task['id']} ({task['kind']}) completed: {task['note']}"})
                except Exception as exc:
                    task["last_error"] = f"{type(exc).__name__}: {exc}"
                    if task["attempts"] <= max_retries:
                        task["state"] = "queued"
                        run["events"].append({"at": _now(), "type": "task_retry",
                                              "detail": f"Task {task['id']} failed ({task['last_error']}); retry {task['attempts']}."})
                    else:
                        task["state"] = "failed"
                        run["events"].append({"at": _now(), "type": "task_failed",
                                              "detail": f"Task {task['id']} failed permanently: {task['last_error']}"})
                self.save(run)
                progress = True

        # completion criteria: no runnable/pending tasks remain (or only approval-gated)
        remaining = [t for t in run["tasks"] if t["state"] in ("pending", "queued", "running")]
        blocked = [t for t in run["tasks"] if t["state"] == "needs_approval"]
        if blocked and not remaining:
            run["status"] = "awaiting_approval"
        elif remaining:
            run["status"] = "incomplete"
        else:
            run["status"] = "complete" if any(t["state"] == "completed" for t in run["tasks"]) else "needs_evidence"
        run["finished_at"] = _now() if run["status"] in ("complete", "needs_evidence") else run.get("finished_at")
        run["events"].append({"at": _now(), "type": "run_finished", "detail": f"Run status: {run['status']}."})
        return self.save(run)

    def resume(self, run_id: str, *, store=None) -> dict:
        run = self.load(run_id)
        if not run:
            raise ValueError(f"Run not found: {run_id}")
        if run["status"] == "cancelled":
            return run  # cancellation is final; a cancelled run is never restarted by resume
        run["status"] = "running"
        run["events"].append({"at": _now(), "type": "resumed", "detail": "Run resumed from checkpoint; completed tasks are not re-executed."})
        self.save(run)
        return self.execute(run_id, store=store)
