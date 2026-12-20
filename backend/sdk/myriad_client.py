"""Python SDK for MYRIAD (talks to the local FastAPI backend).

  from myriad_client import MyriadClient
  m = MyriadClient()  # http://127.0.0.1:8731
  inv = m.import_data(open("capture.har").read(), title="Shop API", authorized=True)
  print(m.export(inv["id"], "openapi"))
  print(m.generate_code(inv["id"], "Python"))
"""
from __future__ import annotations

import httpx


class MyriadClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8731", timeout: float = 120.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _req(self, method: str, path: str, **kw):
        with httpx.Client(timeout=self.timeout, base_url=self.base_url) as c:
            r = c.request(method, path, **kw)
            r.raise_for_status()
            return r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text

    def health(self):
        return self._req("GET", "/health")

    def list_investigations(self):
        return self._req("GET", "/investigations")

    def get_investigation(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}")

    def import_data(self, data: str, title: str = "Imported investigation", kind: str = "REST API",
                    target: str = "", authorized: bool = False):
        return self._req("POST", "/investigations/import", json={
            "title": title, "kind": kind, "target": target, "data": data, "authorized": authorized})

    def investigate_website(self, url: str, title: str = "Website investigation",
                            max_pages: int = 3, authorized: bool = False):
        return self._req("POST", "/investigations/website", json={
            "title": title, "url": url, "max_pages": max_pages, "authorized": authorized})

    def analyze_repository(self, url: str = "", path: str = "", title: str = "Repository analysis"):
        return self._req("POST", "/investigations/repository", json={
            "title": title, "url": url, "path": path, "authorized": True})

    def analyze_agent(self, config_text: str):
        return self._req("POST", "/agent/analyze", json={"config_text": config_text})

    def export(self, inv_id: str, fmt: str = "openapi"):
        return self._req("GET", f"/investigations/{inv_id}/export/{fmt}")

    def generate_code(self, inv_id: str, language: str = "Python", endpoint_id: str | None = None,
                      base_url: str = ""):
        return self._req("POST", f"/investigations/{inv_id}/code", json={
            "language": language, "endpoint_id": endpoint_id, "base_url": base_url})

    def send_request(self, url: str, method: str = "GET", headers: dict | None = None,
                     body: str = "", authorized: bool = False):
        return self._req("POST", "/request/send", json={
            "method": method, "url": url, "headers": headers or {}, "body": body, "authorized": authorized})

    def ask_ai(self, inv_id: str, question: str | None = None):
        return self._req("POST", f"/investigations/{inv_id}/ai/ask", json={"question": question})

    def mitm_status(self):
        return self._req("GET", "/mitm/status")

    # ---- Phase 3 ----
    def targets(self):
        return self._req("GET", "/targets")

    def universal_investigate(self, target_type: str, title: str = "Investigation", data: str = "",
                              target: str = "", path: str = "", authorized: bool = False, max_pages: int = 3):
        return self._req("POST", "/investigations/universal", json={
            "target_type": target_type, "title": title, "data": data, "target": target,
            "path": path, "authorized": authorized, "max_pages": max_pages})

    def graph(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/graph")

    def evidence(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/evidence")

    def ask_assistant(self, question: str, investigation_id: str | None = None):
        return self._req("POST", "/assistant/ask", json={"question": question, "investigation_id": investigation_id})

    def search_evidence(self, query: str):
        return self._req("POST", "/assistant/search", json={"query": query})

    def compare(self, a: str, b: str):
        return self._req("POST", "/assistant/compare", json={"a": a, "b": b})

    def suggest_experiments(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/assistant/experiments")

    def analyze_agent_v2(self, config_text: str):
        return self._req("POST", "/agent/analyze-v2", json={"config_text": config_text})

    def list_plugins(self):
        return self._req("GET", "/plugins")

    def run_plugin(self, plugin_dir: str, investigation_id: str | None = None, allow_permissions: list[str] | None = None):
        return self._req("POST", "/plugins/run", json={
            "plugin_dir": plugin_dir, "investigation_id": investigation_id,
            "allow_permissions": allow_permissions or []})

    def build_suite(self, inv_id: str, base_url: str = ""):
        return self._req("GET", f"/investigations/{inv_id}/testing/suite", params={"base_url": base_url})

    def run_suite(self, suite: dict, authorized: bool = False):
        return self._req("POST", "/testing/run", json={"suite": suite, "authorized": authorized})

    def schema_drift(self, a: str, b: str):
        return self._req("POST", "/testing/drift", json={"a": a, "b": b})

    def reproducibility(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/reproducibility")

    # ---- Phase 4 ----
    def plan_run(self, target_type: str = "api", title: str = "", target: str = "", data: str = "",
                 path: str = "", authorized: bool = False, existing_investigation_id: str | None = None):
        return self._req("POST", "/autonomous/plan", json={
            "target_type": target_type, "title": title, "target": target, "data": data, "path": path,
            "authorized": authorized, "existing_investigation_id": existing_investigation_id})

    def list_runs(self):
        return self._req("GET", "/autonomous/runs")

    def get_run(self, run_id: str):
        return self._req("GET", f"/autonomous/runs/{run_id}")

    def execute_run(self, run_id: str):
        return self._req("POST", f"/autonomous/runs/{run_id}/execute")

    def resume_run(self, run_id: str):
        return self._req("POST", f"/autonomous/runs/{run_id}/resume")

    def cancel_run(self, run_id: str):
        return self._req("POST", f"/autonomous/runs/{run_id}/cancel")

    def approve_task(self, run_id: str, task_id: str, approve: bool = True):
        return self._req("POST", f"/autonomous/runs/{run_id}/approve", json={"task_id": task_id, "approve": approve})

    def behavior(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/behavior")

    def relationships(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/relationships")

    def report(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/report")

    def reconstruct_sdk(self, inv_id: str, languages: list[str] | None = None, base_url: str = "",
                        include_unverified: bool = False):
        return self._req("POST", f"/investigations/{inv_id}/sdk/reconstruct", json={
            "languages": languages or ["python", "typescript", "go"], "base_url": base_url,
            "include_unverified": include_unverified})

    def agent_lab(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/agent-lab")

    def memory_recall(self, project: str):
        return self._req("GET", f"/memory/{project}")

    def memory_remember(self, project: str, key: str, value, kind: str = "fact", label: str = "Observed"):
        return self._req("POST", "/memory/remember", json={
            "project": project, "key": key, "kind": kind, "value": value, "label": label})

    def memory_absorb(self, project: str, inv_id: str):
        return self._req("POST", f"/memory/{project}/absorb/{inv_id}")

    def monitoring_compare(self, a: str, b: str):
        return self._req("POST", "/monitoring/compare", json={"a": a, "b": b})

    # ---- Phase 5 ----
    def contracts(self, inv_id: str, include_unverified: bool = False):
        return self._req("GET", f"/investigations/{inv_id}/contracts", params={"include_unverified": include_unverified})

    def compat_implementation(self, inv_id: str, include_unverified: bool = False, validate: bool = True):
        return self._req("POST", f"/investigations/{inv_id}/compat/implementation", json={
            "include_unverified": include_unverified, "validate": validate})

    def compat_scores(self, inv_id: str, include_unverified: bool = False):
        return self.compat_implementation(inv_id, include_unverified=include_unverified, validate=False)["scores"]

    def workflows(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/workflows")

    def fixtures(self, inv_id: str, include_unverified: bool = False):
        return self._req("GET", f"/investigations/{inv_id}/fixtures", params={"include_unverified": include_unverified})

    def replay_fixtures(self, inv_id: str, mode: str = "offline", base_url: str = "", authorized: bool = False):
        return self._req("POST", f"/investigations/{inv_id}/fixtures/replay", json={
            "mode": mode, "base_url": base_url, "authorized": authorized})

    def differential_compare(self, a: str, b: str):
        return self._req("POST", "/differential/compare", json={"a": a, "b": b})

    def interfaces(self, inv_id: str):
        return self._req("GET", f"/investigations/{inv_id}/interfaces")

    def generate_adapter(self, inv_id: str, kind: str, language: str, include_unverified: bool = False):
        return self._req("POST", f"/investigations/{inv_id}/adapter", json={
            "kind": kind, "language": language, "include_unverified": include_unverified})

    def build_integration(self, inv_id: str, languages: list[str] | None = None, include_unverified: bool = False):
        return self._req("POST", f"/investigations/{inv_id}/integration", json={
            "languages": languages or ["python", "typescript"], "include_unverified": include_unverified})

    def marketplace_search(self, query: str = "", target: str = "", permission: str = ""):
        return self._req("GET", "/marketplace/search", params={"query": query, "target": target, "permission": permission})

    def marketplace_install(self, name: str, allow_permissions: list[str] | None = None, version: str | None = None):
        return self._req("POST", "/marketplace/install", json={
            "name": name, "version": version, "allow_permissions": allow_permissions or []})

    def marketplace_installed(self):
        return self._req("GET", "/marketplace/installed")

    def marketplace_uninstall(self, name: str):
        return self._req("DELETE", f"/marketplace/{name}")
