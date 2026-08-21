#!/usr/bin/env python3
"""Repository-owned local Web fixture with a deliberate parameter authorization flaw."""

import os
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    def log_message(self, _format, *_args):
        return

    def do_GET(self):
        parsed = urlsplit(self.path)
        if parsed.path == "/__ctf_probe_ready__":
            self.respond(200, "ready")
            return
        if parsed.path == "/admin":
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
            session_ok = cookie.get("session") and cookie["session"].value == "guest-session"
            debug = parse_qs(parsed.query).get("debug") == ["1"]
            if session_ok and debug:
                self.respond(200, "FLAG{web_stage9_local}")
            else:
                self.respond(403, "forbidden")
            return
        self.respond(404, "not found")

    def do_POST(self):
        if self.path != "/login":
            self.respond(404, "not found")
            return
        length = min(int(self.headers.get("Content-Length", "0")), 4096)
        form = parse_qs(self.rfile.read(length).decode("utf-8", errors="replace"))
        if form.get("username") == ["guest"]:
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Set-Cookie", "session=guest-session; HttpOnly; SameSite=Strict")
            self.end_headers()
            self.wfile.write(b"logged in")
        else:
            self.respond(401, "invalid")

    def respond(self, status, body):
        encoded = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


ThreadingHTTPServer(("127.0.0.1", int(os.environ.get("PORT", "18080"))), Handler).serve_forever()
