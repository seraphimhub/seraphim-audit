from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "FixtureServer/1.0"

    def do_GET(self) -> None:
        if self.path == "/":
            self._send_html(
                """
                <!doctype html>
                <html>
                  <head>
                    <title>Fixture Home</title>
                    <meta name="generator" content="FixtureCMS 9.9">
                    <script src="http://cdn.example.test/insecure.js"></script>
                  </head>
                  <body>
                    <!-- TODO remove debug token before production -->
                    <a href="/login">Login</a>
                    <script>const api_key = "super-secret-demo-token";</script>
                  </body>
                </html>
                """
            )
            return
        if self.path == "/login":
            self._send_html(
                """
                <!doctype html>
                <html>
                  <head><title>Login</title></head>
                  <body>
                    <form method="post" action="http://127.0.0.1/login">
                      <input type="text" name="email">
                      <input type="password" name="password">
                      <button>Login</button>
                    </form>
                  </body>
                </html>
                """
            )
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_html(self, body: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Set-Cookie", "sid=fixture123; Path=/")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def make_server(port: int = 0) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), FixtureHandler)


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    server = make_server(port)
    host, actual_port = server.server_address
    print(f"http://{host}:{actual_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

