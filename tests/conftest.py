import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class _Handler(BaseHTTPRequestHandler):
    hardened = False

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/":
            body = b'<html><body><script src="http://cdn.example/lib.js"></script>Hello</body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
            self.send_header("Set-Cookie", "laravel_session=abc123; path=/")
            if self.hardened:
                self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/.env" and not self.hardened:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"APP_KEY=base64:fake\nDB_PASSWORD=fake\n")
            return
        if self.path == "/.git/HEAD":
            self.send_response(403)
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()


def _serve(hardened: bool):
    handler = type("H", (_Handler,), {"hardened": hardened})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


@pytest.fixture
def weak_site():
    s = _serve(hardened=False)
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()


@pytest.fixture
def better_site():
    s = _serve(hardened=True)
    yield f"http://127.0.0.1:{s.server_port}"
    s.shutdown()
