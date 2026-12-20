"""Autonomous website investigation helpers (Phase 4).

Pure, testable analysis of already-authorized website evidence:
- sitemap discovery (robots.txt Sitemap lines + /sitemap.xml <loc> entries)
- navigation mapping (same-host anchors, nav landmarks)
- form structure discovery WITHOUT submission (action, method, fields, state-changing flag)
- client-side route hints (hash routes, SPA route tables, inline /api paths)
- page -> endpoint relations (which captured page is associated with which API call)

Every finding is labelled. Forms are *described*, never submitted: submission is an
approval-gated task (kind "form-submit" / "website-interact") in the orchestrator.

`fetcher(url) -> (status:int, text:str) | None` is injectable so sitemap parsing is
testable without network access. When omitted, httpx is used (authorized targets only).
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

MAX_HTML = 400_000
ROUTE_RE = re.compile(r"""path\s*:\s*["'`](/[A-Za-z0-9_\-/:.]*)["'`]""")
INLINE_API_RE = re.compile(r"""["'`](/(?:api|graphql|v\d|rest|rpc)[A-Za-z0-9_\-/{}.]*)["'`]""")


class _PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.links: list[dict] = []
        self.scripts: list[str] = []
        self._form: dict | None = None
        self._in_script = False
        self._script_buf: list[str] = []
        self._in_nav = False
        self._all_scripts: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get").lower(),
                          "id": a.get("id") or "", "fields": []}
        elif tag in ("input", "select", "textarea") and self._form is not None:
            itype = (a.get("type") or ("textarea" if tag == "textarea" else "text")).lower()
            name = a.get("name") or a.get("id") or ""
            if itype not in ("submit", "button", "reset", "image"):
                self._form["fields"].append({"name": name, "type": itype,
                                             "required": "required" in a})
        elif tag == "nav":
            self._in_nav = True
        elif tag == "a" and a.get("href"):
            self.links.append({"href": a.get("href"), "in_nav": self._in_nav,
                               "text": (a.get("aria-label") or a.get("title") or "")[:60]})
        elif tag == "script":
            self._in_script = True
            self._script_buf = []
            if a.get("src"):
                self.scripts.append(a.get("src"))

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            action = self._form.get("action") or ""
            method = self._form.get("method") or "get"
            types = {f["type"] for f in self._form["fields"]}
            self._form["state_changing"] = bool(method != "get" or re.search(r"delete|logout|checkout|pay|order|submit", action + " " + self._form.get("id", ""), re.I))
            self._form["has_password"] = "password" in types
            self._form["field_count"] = len(self._form["fields"])
            self.forms.append(self._form)
            self._form = None
        elif tag == "nav":
            self._in_nav = False
        elif tag == "script" and self._in_script:
            self._in_script = False
            body = "".join(self._script_buf)
            if body.strip():
                self._all_scripts.append(body)
            self._script_buf = []

    def handle_data(self, data):
        if self._in_script:
            self._script_buf.append(data)


def parse_html_intel(html: str, page_url: str, host: str | None = None) -> dict:
    """Extract navigation, forms, client routes and inline endpoints from one page's HTML."""
    html = (html or "")[:MAX_HTML]
    host = host or urlparse(page_url).netloc
    p = _PageParser()
    try:
        p.feed(html)
    except Exception:
        pass
    nav_links, external_links = [], []
    for l in p.links:
        href = l["href"] or ""
        if href.startswith(("javascript:", "mailto:", "tel:")):
            continue
        full = urljoin(page_url, href)
        parsed = urlparse(full)
        if parsed.scheme not in ("http", "https"):
            continue
        entry = {"href": full, "in_nav": l["in_nav"], "text": l["text"]}
        if parsed.netloc == host:
            if entry not in nav_links:
                nav_links.append(entry)
        elif len(external_links) < 40:
            external_links.append(entry)
    # client-side routes: hash routes in links + route tables / inline API paths in scripts
    client_routes = set()
    for l in nav_links:
        frag = urlparse(l["href"]).fragment
        if frag.startswith("/"):
            client_routes.add("#" + frag.split("?")[0])
    inline_endpoints = set()
    for js in p._all_scripts:
        for m in ROUTE_RE.finditer(js):
            client_routes.add(m.group(1))
        for m in INLINE_API_RE.finditer(js):
            inline_endpoints.add(m.group(1).rstrip(".,;"))
    for f in p.forms:
        action = f.get("action") or ""
        if action and re.match(r"^https?://", action):
            f["action_url"] = action
        elif action:
            f["action_url"] = urljoin(page_url, action)
        else:
            f["action_url"] = page_url
        if re.match(r"^/(api|graphql|v\d)", f.get("action") or ""):
            inline_endpoints.add(f["action"])
    return {
        "page": page_url,
        "forms": p.forms,
        "nav_links": nav_links[:80],
        "external_links": external_links,
        "client_routes": sorted(client_routes)[:80],
        "inline_endpoints": sorted(inline_endpoints)[:60],
        "scripts": p.scripts[:30],
        "title_hint": "",
        "label": "Observed (page HTML)",
    }


def _default_fetcher(url: str, timeout: float = 10.0):
    try:
        import httpx
        r = httpx.get(url, timeout=timeout, follow_redirects=True, headers={"User-Agent": "MYRIAD-website-investigator"})
        ctype = r.headers.get("content-type", "")
        if "html" in ctype or "xml" in ctype or "text" in ctype or "json" in ctype:
            return r.status_code, r.text[:MAX_HTML]
        return r.status_code, ""
    except Exception:
        return None


def discover_sitemap(base_url: str, fetcher=None, max_urls: int = 200) -> dict:
    """Discover sitemap URLs via robots.txt Sitemap lines and /sitemap.xml. Read-only GETs."""
    fetcher = fetcher or _default_fetcher
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    robots_sitemaps: list[str] = []
    sitemap_urls: list[str] = []
    attempted = []
    notes = []

    r = fetcher(origin + "/robots.txt")
    if r and r[0] == 200 and r[1]:
        for line in r[1].splitlines():
            m = re.match(r"\s*sitemap\s*:\s*(\S+)", line, re.I)
            if m:
                robots_sitemaps.append(m.group(1))
        notes.append(f"robots.txt fetched (HTTP 200): {len(robots_sitemaps)} Sitemap line(s).")
    else:
        notes.append("robots.txt not available (or fetch failed); continuing with /sitemap.xml.")

    candidates = list(dict.fromkeys(robots_sitemaps + [origin + "/sitemap.xml"]))
    for sm in candidates[:5]:
        attempted.append(sm)
        res = fetcher(sm)
        if not res or res[0] != 200 or not res[1]:
            continue
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", res[1], re.I)
        if not locs and "<sitemapindex" in res[1].lower():
            # sitemap index: follow child sitemaps (bounded)
            for child in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", res[1], re.I)[:3]:
                res2 = fetcher(child)
                if res2 and res2[0] == 200 and res2[1]:
                    locs += re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", res2[1], re.I)
        for loc in locs:
            if urlparse(loc).netloc == parsed.netloc and loc not in sitemap_urls:
                sitemap_urls.append(loc)
        if sitemap_urls:
            notes.append(f"Sitemap {sm}: {len(locs)} <loc> entr{'y' if len(locs) == 1 else 'ies'} ({len(sitemap_urls)} same-host kept).")
    sitemap_urls = sitemap_urls[:max_urls]
    return {"origin": origin, "attempted": attempted, "robots_sitemaps": robots_sitemaps,
            "sitemap_urls": sitemap_urls, "count": len(sitemap_urls),
            "label": "Observed (sitemap XML)" if sitemap_urls else "Unverified",
            "notes": notes or ["No sitemap URLs discovered."]}


def analyze_pages(pages: list[dict], endpoints: list[dict], base_url: str = "") -> dict:
    """Aggregate page-level intel captured during a crawl + relate pages to endpoints."""
    pages = pages or []
    forms, client_routes, inline_endpoints = [], set(), set()
    nav = []
    for p in pages:
        url = p.get("url", "")
        for f in p.get("forms") or []:
            forms.append({**f, "page": url, "evidence": "Observed"})
        for r in p.get("client_routes") or []:
            client_routes.add(r)
        for ie in p.get("inline_endpoints") or []:
            inline_endpoints.add(ie)
        for l in (p.get("nav_links") or []):
            href = l.get("href") or ""
            if href and all(x["href"] != href for x in nav):
                nav.append({"href": href, "text": l.get("text", "")})
    # page -> endpoint relations
    relations = []
    ep_paths = {}
    for e in endpoints or []:
        path = e.get("path") or ""
        if e.get("method") in ("TOOL", "WS") or not path:
            continue
        ep_paths.setdefault(path, []).append(e)
    for p in pages:
        purl = urlparse(p.get("url", ""))
        ppath = purl.path or "/"
        page_ref = p.get("url", "")
        for path, eps in ep_paths.items():
            ep_key = f"{eps[0].get('method')} {path}"
            if path == ppath:
                relations.append({"page": page_ref, "endpoint": ep_key, "relation": "page_url_is_endpoint",
                                  "label": "Observed", "refs": [page_ref]})
            elif not path.startswith(ppath.rstrip("/") + "/x") and (
                    (ppath == "/" and path.count("/") <= 2) or ppath.split("/")[1:2] == path.split("/")[1:2] and len(path.split("/")) <= 4):
                # same first segment (or page is the SPA shell at /) and the endpoint is shallow -> likely page's data calls
                relations.append({"page": page_ref, "endpoint": ep_key, "relation": "page_associated_call",
                                  "label": "Inferred",
                                  "refs": [page_ref, eps[0].get("url") or path]})
        for l in p.get("links") or []:
            lp = urlparse(l).path or "/"
            if lp in ep_paths:
                relations.append({"page": page_ref, "endpoint": f"{ep_paths[lp][0].get('method')} {lp}",
                                  "relation": "links_to_endpoint_path", "label": "Observed", "refs": [page_ref, l]})
                continue
            # a link to a concrete resource under an endpoint path template,
            # e.g. /api/v2/products/101 -> endpoint /api/v2/products
            prefixes = [ep for ep in ep_paths if lp.startswith(ep.rstrip("/") + "/")]
            if prefixes:
                ep = max(prefixes, key=len)
                relations.append({"page": page_ref, "endpoint": f"{ep_paths[ep][0].get('method')} {ep}",
                                  "relation": "links_to_endpoint_path", "label": "Inferred", "refs": [page_ref, l]})
    # cap relations to keep artifacts compact
    seen = set()
    uniq = []
    for r in relations:
        key = (r["page"], r["endpoint"], r["relation"])
        if key in seen:
            continue
        seen.add(key); uniq.append(r)
    state_changing = [f for f in forms if f.get("state_changing")]
    return {
        "base_url": base_url,
        "pages": len(pages),
        "forms": forms,
        "state_changing_forms": len(state_changing),
        "form_note": ("Form structure is Observed from page HTML. No form was submitted. Submitting a state-changing form requires explicit human approval (approval-gated task)."
                      if forms else "No <form> elements were found in the captured page HTML."),
        "nav": nav[:80],
        "client_routes": sorted(client_routes)[:80],
        "inline_endpoints": sorted(inline_endpoints)[:60],
        "page_endpoint_relations": uniq[:120],
        "counts": {"forms": len(forms), "state_changing_forms": len(state_changing),
                   "nav_links": len(nav), "client_routes": len(client_routes),
                   "inline_endpoints": len(inline_endpoints), "page_endpoint_relations": len(uniq)},
        "label": "Observed (page HTML captured by Playwright)" if pages else "Unverified",
    }


def _probe_fetcher(url: str, timeout: float = 10.0):
    try:
        import httpx
        r = httpx.head(url, timeout=timeout, follow_redirects=True,
                       headers={"User-Agent": "MYRIAD-website-investigator"})
        return r.status_code
    except Exception:
        return None


def probe_form_actions(actions, fetcher=None, max_actions: int = 5) -> dict:
    """Read-only reachability probe of form action URLs, run only after human approval.

    Uses HEAD only: no form fields are ever submitted and MYRIAD does not change state.
    Real state-changing submissions remain a manual operator action outside MYRIAD.
    """
    fetcher = fetcher or _probe_fetcher
    results = []
    for a in list(actions)[:max_actions]:
        status = fetcher(a)
        if status is None:
            results.append({"url": a, "status": None, "reachable": None, "label": "Unverified"})
        else:
            results.append({"url": a, "status": status, "reachable": status < 500, "label": "Observed"})
    return {"method": "HEAD", "count": len(results), "results": results,
            "note": "Approved read-only HEAD probe of form action URLs. No form fields were submitted and no state was changed by MYRIAD."}


def forms_evidence(intel: dict) -> list[dict]:
    """Evidence items (Observed/Inferred) derived from form discovery."""
    out = []
    for f in intel.get("forms") or []:
        names = [x["name"] for x in f.get("fields") or [] if x.get("name")]
        out.append({"id": f"form-{len(out)+1}", "kind": "form", "label": "Observed",
                    "summary": f"Form on {f.get('page')} → {f.get('method', 'get').upper()} {f.get('action_url') or f.get('action') or '(self)'} with {len(names)} field(s){': ' + ', '.join(names[:8]) if names else ''}"
                               + ("; flagged state-changing (never auto-submitted)" if f.get("state_changing") else ""),
                    "refs": [f.get("page", "")], "source": "page HTML"})
    return out
