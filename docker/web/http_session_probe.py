#!/usr/bin/env python3
"""Launch one local challenge app and execute a bounded cookie-preserving request plan."""

import argparse
import base64
import http.client
import json
import os
import subprocess
import sys
import time
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

HOST = "127.0.0.1"
PORT = 18080


def fail(message: str, code: int = 2) -> None:
    print(json.dumps({"error": message}), file=sys.stderr)
    raise SystemExit(code)


def safe_app(value: str) -> str:
    workspace = "/workspace"
    lexical = os.path.abspath(value)
    if os.path.commonpath((workspace, lexical)) != workspace:
        fail("app path escaped /workspace")
    current = workspace
    for component in os.path.relpath(lexical, workspace).split(os.sep):
        current = os.path.join(current, component)
        if os.path.islink(current):
            fail("symbolic links are forbidden in app paths")
    resolved = os.path.realpath(lexical)
    if not os.path.isfile(resolved) or not resolved.endswith(".py"):
        fail("app must be a regular non-symlink Python file")
    return resolved


def validate_path(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        fail("request path length is invalid")
    parsed = urlsplit(value)
    if (not value.startswith("/") or value.startswith("//") or parsed.scheme or parsed.netloc
            or "\\" in value or any(ord(char) < 32 for char in value)):
        fail("only local relative HTTP paths are allowed")
    return value


parser = argparse.ArgumentParser()
parser.add_argument("app")
parser.add_argument("--steps-b64", required=True)
parser.add_argument("--success-marker", required=True)
args = parser.parse_args()
app = safe_app(args.app)
if not 1 <= len(args.success_marker) <= 128 or any(ord(c) < 32 for c in args.success_marker):
    fail("invalid success marker")
try:
    raw_plan = base64.b64decode(args.steps_b64, altchars=b"-_", validate=True)
    if len(raw_plan) > 524288:
        fail("encoded request plan is too large")
    steps = json.loads(raw_plan)
except (ValueError, json.JSONDecodeError) as exc:
    fail(f"invalid request plan JSON: {exc}")
if not isinstance(steps, list) or not 1 <= len(steps) <= 8:
    fail("request plan must contain between 1 and 8 steps")

validated = []
for step in steps:
    if not isinstance(step, dict) or set(step) != {"method", "path", "body", "content_type"}:
        fail("request step schema is invalid")
    method = step["method"]
    if method not in {"GET", "POST"}:
        fail("request method is not allowlisted")
    path = validate_path(step["path"])
    body = step["body"]
    if not isinstance(body, str) or len(body.encode("utf-8")) > 65536:
        fail("request body exceeds 65536 bytes")
    content_type = step["content_type"]
    if content_type not in {"application/x-www-form-urlencoded", "application/json"}:
        fail("content type is not allowlisted")
    validated.append((method, path, body, content_type))

environment = {"PATH": os.environ.get("PATH", ""), "PYTHONUNBUFFERED": "1", "PORT": str(PORT)}
server = subprocess.Popen([sys.executable, app], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=environment)
cookies: dict[str, str] = {}
responses = []
try:
    for _ in range(40):
        if server.poll() is not None:
            fail("local challenge app exited during startup")
        try:
            connection = http.client.HTTPConnection(HOST, PORT, timeout=0.1)
            connection.request("GET", "/__ctf_probe_ready__")
            connection.getresponse().read(1024)
            connection.close()
            break
        except OSError:
            time.sleep(0.05)
    else:
        fail("local challenge app did not become ready")

    for index, (method, path, body, content_type) in enumerate(validated, 1):
        headers = {"Content-Type": content_type, "Connection": "close"}
        if cookies:
            headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in cookies.items())
        encoded = body.encode("utf-8") if method == "POST" else None
        connection = http.client.HTTPConnection(HOST, PORT, timeout=3)
        connection.request(method, path, body=encoded, headers=headers)
        response = connection.getresponse()
        payload = response.read(1048577)
        if len(payload) > 1048576:
            fail("response body exceeds 1 MiB")
        for header, value in response.getheaders():
            if header.lower() == "set-cookie":
                parsed_cookie = SimpleCookie(value)
                for name, morsel in parsed_cookie.items():
                    cookies[name] = morsel.value
        location = response.getheader("Location")
        if location is not None:
            validate_path(location)
        recorded_headers = {"content-type": response.getheader("Content-Type", "")}
        if location is not None:
            recorded_headers["location"] = location
        responses.append({"step": index, "method": method, "path": path,
                          "status": response.status, "headers": recorded_headers,
                          "body": payload.decode("utf-8", errors="replace")})
        connection.close()
finally:
    server.terminate()
    try:
        server.wait(timeout=2)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait(timeout=2)

success = any(args.success_marker in response["body"] for response in responses)
print(json.dumps({"operation": "session-probe", "requests_sent": len(responses),
                  "cookie_names": sorted(cookies), "responses": responses,
                  "success": success, "success_marker": args.success_marker}, sort_keys=True))
raise SystemExit(0 if success else 1)
