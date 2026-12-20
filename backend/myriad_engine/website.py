"""Playwright website investigation (authorized targets only).

Loads a URL in headless Chromium, records every request/response (the same
shape as a HAR), extracts links/scripts, and feeds everything through the
shared engine. Requires: pip install playwright && playwright install chromium
If Playwright is unavailable the API returns a clear, actionable error instead
of a fake result.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

from .engine import endpoint_from_request, merge_endpoints, redact_text
from .siteintel import analyze_pages, discover_sitemap, parse_html_intel

MAX_RESP_BYTES = 200_000


def playwright_available() -> bool:
    try:
        import playwright  # noqa: F401
        return True
    except Exception:
        return False


def investigate_website(url: str, *, authorized: bool, max_pages: int = 3,
                        wait_ms: int = 1500, timeout_s: int = 30, fetcher=None) -> dict:
    if not authorized:
        return {"error": "Authorization required: confirm you own this site or are authorized to inspect it.",
                "endpoints": [], "pages": [], "notes": []}
    if not playwright_available():
        return {"error": ("Playwright is not installed. Run: pip install playwright && "
                          "playwright install chromium   (or: paru -S python-playwright on Arch)"),
                "endpoints": [], "pages": [], "notes": []}
    if not re.match(r"https?://", url or ""):
        return {"error": "Target must be an http(s) URL.", "endpoints": [], "pages": [], "notes": []}

    from playwright.sync_api import sync_playwright

    raw_eps: list[dict] = []
    pages: list[dict] = []
    queue = [url]
    visited: set[str] = set()
    base_host = urlparse(url).netloc
    notes: list[str] = []

    # Phase 4: read-only sitemap discovery (robots.txt Sitemap lines + /sitemap.xml) seeds the crawl.
    sitemap = discover_sitemap(url, fetcher=fetcher)
    sitemap_queue = list(sitemap.get("sitemap_urls") or [])
    notes.extend(sitemap.get("notes") or [])

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            ctx = browser.new_context(ignore_https_errors=False)

            def on_request(req):
                try:
                    raw_eps.append((req, None))
                except Exception:
                    pass

            page = ctx.new_page()

            def handler(req):
                entry = {"method": req.method, "url": req.url,
                         "req_headers": dict(req.headers),
                         "req_body": _safe(lambda: req.post_data) or ""}
                raw_eps.append(entry)

            page.on("request", handler)

            def resp_handler(resp):
                try:
                    headers = dict(resp.headers)
                    body = ""
                    ctype = headers.get("content-type", "")
                    if any(k in ctype for k in ("json", "text", "xml", "javascript")):
                        body = resp.text()[:MAX_RESP_BYTES]
                    # attach to the matching pending entry (most recent with same URL+method)
                    for e in reversed(raw_eps):
                        if e["url"] == resp.url and "status" not in e:
                            e["status"] = resp.status
                            e["res_headers"] = headers
                            e["res_body"] = body
                            break
                except Exception:
                    pass

            page.on("response", resp_handler)

            while queue and len(visited) < max_pages:
                current = queue.pop(0)
                if current in visited:
                    continue
                visited.add(current)
                try:
                    resp = page.goto(current, wait_until="networkidle", timeout=timeout_s * 1000)
                except Exception:
                    try:
                        resp = page.goto(current, wait_until="domcontentloaded", timeout=timeout_s * 1000)
                    except Exception as exc:
                        notes.append(f"Could not load {current}: {redact_text(str(exc))[:200]}")
                        continue
                try:
                    page.wait_for_timeout(wait_ms)
                except Exception:
                    pass
                title = ""
                try:
                    title = page.title()
                except Exception:
                    pass
                links = page.eval_on_selector_all(
                    "a[href]", "els => els.map(e => e.href)") or []
                scripts = page.eval_on_selector_all(
                    "script[src]", "els => els.map(e => e.src)") or []
                # Phase 4: structure discovery from page HTML (forms never submitted, nav, client routes)
                intel = {"forms": [], "nav_links": [], "client_routes": [], "inline_endpoints": []}
                try:
                    intel = parse_html_intel(page.content(), current, base_host)
                except Exception as exc:
                    notes.append(f"HTML structure parse skipped for {current}: {redact_text(str(exc))[:120]}")
                pages.append({"url": current, "title": title,
                              "status": resp.status if resp else None,
                              "links": links[:60], "scripts": scripts[:30],
                              "forms": intel["forms"], "nav_links": intel["nav_links"],
                              "client_routes": intel["client_routes"],
                              "inline_endpoints": intel["inline_endpoints"]})
                for href in links + [l["href"] for l in intel["nav_links"]]:
                    full = urljoin(current, href)
                    if urlparse(full).netloc == base_host and full.split("#")[0] not in visited and full not in queue and full.split("#")[0] not in queue:
                        queue.append(full)
                # pull sitemap-discovered URLs (bounded by max_pages)
                while sitemap_queue and len(queue) < max_pages * 3:
                    nxt = sitemap_queue.pop(0)
                    if nxt not in visited and nxt not in queue:
                        queue.append(nxt)
            ctx.close()
        finally:
            browser.close()

    endpoints = []
    for e in raw_eps:
        endpoints.append(endpoint_from_request(
            method=e["method"], url=e["url"], req_headers=e.get("req_headers") or {},
            res_headers=e.get("res_headers") or {}, status=e.get("status"),
            req_body=e.get("req_body") or "", res_body=e.get("res_body") or "",
            source="Playwright capture"))
    merged = merge_endpoints(endpoints)
    intel = analyze_pages(pages, merged, url)
    notes.append(f"Visited {len(visited)} page(s) (max {max_pages}); captured {len(raw_eps)} request(s) before grouping.")
    notes.append("Navigation stayed on the target host; third-party requests are recorded as endpoints but not crawled.")
    notes.append(f"Structure discovery: {intel['counts']['forms']} form(s) ({intel['counts']['state_changing_forms']} state-changing — not submitted), "
                 f"{intel['counts']['nav_links']} nav link(s), {intel['counts']['client_routes']} client route hint(s), "
                 f"{intel['counts']['page_endpoint_relations']} page→endpoint relation(s).")
    return {"pages": pages, "endpoints": merged, "notes": notes,
            "captured_requests": len(raw_eps), "sitemap": sitemap, "site_intel": intel}
