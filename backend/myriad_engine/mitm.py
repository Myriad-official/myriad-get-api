"""mitmproxy integration.

Two real paths, no fakes:
1. Convert an existing mitmproxy flow dump (.mitm / mitmdump output) — via the
   mitmproxy Python API when installed — into HAR-shaped entries for the engine.
2. Manager for a local `mitmdump` subprocess writing flows you can then import,
   plus the exact commands to proxy a browser/device through it.

Only ever point mitmproxy at traffic from devices/accounts you own.
"""
from __future__ import annotations

import os
import signal
import subprocess


def mitmproxy_available() -> bool:
    try:
        import mitmproxy  # noqa: F401
        return True
    except Exception:
        return False


def _header_dict(headers) -> dict:
    out = {}
    try:
        items = headers.items() if hasattr(headers, "items") else headers
        for k, v in items:
            out[str(k)] = str(v)
    except Exception:
        pass
    return out


def flows_file_to_har(path: str) -> dict:
    """Convert a mitmproxy flow file to a HAR dict using mitmproxy's own reader."""
    if not mitmproxy_available():
        return {"error": ("mitmproxy Python package not installed. Run: pip install mitmproxy "
                          "(Arch: paru -S python-mitmproxy), or export HAR from mitmproxy UI "
                          "and import it as HAR instead.")}
    if not os.path.exists(path):
        return {"error": f"Flow file not found: {path}"}
    from mitmproxy import io as mio
    from mitmproxy.net.http.http1 import assemble

    entries = []
    with open(path, "rb") as f:
        reader = mio.FlowReader(f)
        for flow in reader.stream():
            req = getattr(flow, "request", None)
            if req is None:
                continue
            resp = getattr(flow, "response", None)
            req_body = b""
            try:
                req_body = req.content or b""
            except Exception:
                pass
            res_body = b""
            if resp is not None:
                try:
                    res_body = resp.content or b""
                except Exception:
                    pass
            entries.append({
                "request": {"method": req.method, "url": req.pretty_url,
                            "headers": [{"name": k, "value": v} for k, v in _header_dict(req.headers).items()],
                            "postData": {"text": req_body.decode("utf-8", "replace")}},
                "response": {"status": resp.status_code if resp else 0,
                             "headers": [{"name": k, "value": v} for k, v in _header_dict(resp.headers).items()] if resp else [],
                             "content": {"text": res_body.decode("utf-8", "replace")}}})
    return {"log": {"version": "1.2", "creator": {"name": "MYRIAD+mitmproxy", "version": "2.0.0"},
                    "entries": entries}}


class MitmCapture:
    """Owns one mitmdump subprocess writing a flows file for later import."""

    def __init__(self, port: int = 8080, flow_file: str = "data/capture.mitm"):
        self.port = port
        self.flow_file = flow_file
        self.proc: subprocess.Popen | None = None

    def start(self) -> dict:
        if self.proc and self.proc.poll() is None:
            return {"started": False, "message": f"mitmdump already running (pid {self.proc.pid}) on :{self.port}"}
        os.makedirs(os.path.dirname(os.path.abspath(self.flow_file)), exist_ok=True)
        self.proc = subprocess.Popen(
            ["mitmdump", "--listen-port", str(self.port), "--write-flows", self.flow_file],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return {"started": True, "pid": self.proc.pid, "port": self.port, "flow_file": self.flow_file,
                "next": (f"Point your OWN browser/device proxy at 127.0.0.1:{self.port}, install the "
                         f"mitmproxy CA (http://mitm.it on the proxied device), browse your authorized "
                         f"target, then stop capture and import {self.flow_file}.")}

    def stop(self) -> dict:
        if not self.proc or self.proc.poll() is not None:
            return {"stopped": False, "message": "No mitmdump process owned by MYRIAD is running."}
        pid = self.proc.pid
        self.proc.send_signal(signal.SIGINT)
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        self.proc = None
        return {"stopped": True, "pid": pid, "flow_file": self.flow_file}

    def status(self) -> dict:
        running = bool(self.proc and self.proc.poll() is None)
        return {"running": running, "pid": self.proc.pid if running else None,
                "port": self.port, "flow_file": self.flow_file,
                "exists": os.path.exists(self.flow_file)}
