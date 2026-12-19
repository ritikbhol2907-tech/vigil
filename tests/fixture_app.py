"""Vulnerable mini app used by the test suite. Never ship this anywhere real."""

from __future__ import annotations

import base64
import http.server
import json
import threading
import time


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


JWT_HEADER = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode())
JWT_PAYLOAD = _b64url(json.dumps({"sub": "1234567890", "admin": True}).encode())
ALG_NONE_JWT = f"{JWT_HEADER}.{JWT_PAYLOAD}."

WEAK_CSP = "default-src * 'unsafe-inline' 'unsafe-eval'"

INDEX_COOKIES = [
    "session_id=abc123; Path=/; Max-Age=946080000",  # 30 years, no flags
    "theme=dark; Path=/",  # no flags at all
]

INDEX_HTML = """<!doctype html>
<html>
<head><title>Fixture App</title></head>
<!-- TODO: remove before prod; aws_access_key_id=AKIAIOSFODNN7EXAMPLE -->
<body>
<h1>Vulnerable fixture</h1>
<script>
// debug only: password=hunter2fixture
console.log("fixture");
</script>
</body>
</html>
"""

OPENAPI_DOC = {
    "openapi": "3.0.0",
    "info": {"title": "Fixture API", "version": "1.0"},
    "paths": {},
}


class FixtureHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    hits: list[str] = []

    def log_message(self, format, *args):  # silence per-request test noise
        pass

    def do_GET(self):
        FixtureHandler.hits.append(self.path)
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._respond(
                200,
                INDEX_HTML.encode(),
                "text/html; charset=utf-8",
                headers={"Content-Security-Policy": WEAK_CSP},
                cookies=INDEX_COOKIES,
            )
        elif path == "/.git/HEAD":
            self._respond(200, b"ref: refs/heads/main\n", "text/plain")
        elif path == "/swagger.json":
            self._respond(200, json.dumps(OPENAPI_DOC).encode(), "application/json")
        elif path == "/api-docs":
            self._respond(
                200,
                b"<html><body><h1>API docs placeholder</h1></body></html>",
                "text/html; charset=utf-8",
            )
        elif path == "/token":
            self._respond(
                200,
                b"token served",
                "text/plain",
                cookies=[f"jwt={ALG_NONE_JWT}; Path=/"],
            )
        elif path == "/slow":
            time.sleep(2)
            self._respond(200, b"slow ok", "text/plain")
        elif path.startswith("/api/"):
            headers = {}
            origin = self.headers.get("Origin")
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            self._respond(200, b'{"ok": true}', "application/json", headers=headers)
        else:
            self._respond(404, b"not found", "text/plain")

    def _respond(self, status, body, content_type, headers=None, cookies=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)


class FixtureServer:
    """Threaded fixture app on an ephemeral port. Start once per test session."""

    def __init__(self) -> None:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()