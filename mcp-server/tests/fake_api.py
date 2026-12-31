"""Tiny fake LiveAPISec Developer API for MCP server tests (no network)."""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse


@dataclass
class FakeState:
    scopes: list[str] = field(default_factory=lambda: ["projects:read"])
    requests: list[dict] = field(default_factory=list)
    fail_whoami_status: int | None = None
    audit_payloads: list[dict] = field(default_factory=list)


@contextmanager
def fake_api():
    state = FakeState()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):  # silence test output
            return

        def _send(self, status: int, body=None, content_type="application/json"):
            raw = b""
            if body is not None:
                if isinstance(body, bytes):
                    raw = body
                else:
                    raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _record(self, body=None):
            state.requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "auth": self.headers.get("Authorization", ""),
                    "body": body,
                }
            )

        def do_GET(self):
            parsed = urlparse(self.path)
            path = parsed.path
            self._record()
            if path == "/developers/whoami":
                if state.fail_whoami_status:
                    self._send(
                        state.fail_whoami_status,
                        {"title": "Unauthorized", "detail": "invalid API key las_dev_secret"},
                    )
                    return
                self._send(
                    200,
                    {
                        "organisation_id": "org_test",
                        "organisation_name": "Test Org",
                        "prefix": "las_dev_test",
                        "scopes": state.scopes,
                        "expires_at": None,
                    },
                )
            elif path == "/developers/projects":
                self._send(200, [{"project_id": "proj-1", "name": "demo"}])
            elif path == "/developers/projects/proj-1":
                self._send(200, {"project_id": "proj-1", "name": "demo", "endpoints_count": 2})
            elif path == "/developers/projects/proj-1/scans":
                self._send(200, [{"scan_id": "scan-1", "status": "completed", "summary": {}}])
            elif path == "/developers/projects/proj-1/scans/scan-1/findings":
                self._send(200, [{"id": "f1", "severity": "high", "title": "BOLA"}])
            elif path == "/developers/projects/proj-1/scans/scan-1/verdict":
                self._send(200, {"verdict": "fail", "fail_on": "high", "counts": {"new": 1}})
            elif path == "/developers/projects/proj-1/scans/scan-1/compliance":
                self._send(200, {"frameworks": {}, "disclaimer": "indicative"})
            elif path == "/developers/projects/proj-1/scans/scan-1/certificate.pdf":
                self._send(200, b"%PDF-1.4 fake", content_type="application/pdf")
            elif path == "/developers/certificate":
                q = parse_qs(parsed.query)
                self._send(
                    200,
                    {
                        "scope": q.get("scope", ["project"])[0],
                        "project": q.get("project", [""])[0],
                        "trust_url": "https://liveapisec.com/trust/demo",
                    },
                )
            elif path == "/developers/projects/proj-1/ask-sessions":
                self._send(200, [{"session_id": "ask-1", "answered": 1}])
            elif path == "/developers/ask-sessions/ask-1":
                self._send(200, {"session_id": "ask-1", "questions": []})
            else:
                self._send(404, {"title": "Not found", "detail": path})

        def do_POST(self):
            parsed = urlparse(self.path)
            path = parsed.path
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            try:
                body = json.loads(raw) if raw else None
            except ValueError:
                body = None
            self._record(body)
            if path == "/developers/mcp/audit":
                state.audit_payloads.append(body or {})
                self._send(204)
            elif path == "/developers/projects/proj-1/scans":
                self._send(202, {"scan_id": "scan-new", "status": "queued", "payload": body})
            elif path == "/developers/projects/proj-1/hacker-scans":
                self._send(
                    202,
                    {
                        "scan_id": "scan-hacker",
                        "status": "queued",
                        "mode": "hacker",
                        "payload": body,
                    },
                )
            elif path == "/developers/projects/proj-1/ask-sessions":
                self._send(201, {"session_id": "ask-new", "payload": body})
            elif path == "/developers/ask-sessions/ask-1/answers":
                self._send(200, {"session_id": "ask-1", "answer": body})
            elif path == "/developers/ask-sessions/ask-1/followups":
                self._send(200, {"session_id": "ask-1", "added": 2})
            else:
                self._send(404, {"title": "Not found", "detail": path})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
