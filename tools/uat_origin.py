"""Tiny origin used to exercise the KoriSec watcher."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, content_type: str = "text/plain") -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/login"):
            self._send(200, b"<html><body>login</body></html>", "text/html")
            return
        if self.path in ("/.env", "/wp-admin", "/admin"):
            self._send(404, b"missing")
            return
        self._send(200, b"<html><body>origin ok</body></html>", "text/html")

    def do_POST(self):
        if self.path.startswith("/login") or self.path.startswith("/auth/"):
            self._send(401, b"denied")
            return
        self._send(200, b"ok")

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 18091), Handler).serve_forever()
