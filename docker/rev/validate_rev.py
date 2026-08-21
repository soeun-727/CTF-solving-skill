#!/usr/bin/env python3
"""Run one bounded candidate input against a local Rev fixture."""

import argparse
import json
import os
import subprocess
import sys


def fail(message: str, code: int = 2) -> None:
    print(json.dumps({"error": message}), file=sys.stderr)
    raise SystemExit(code)


def safe_binary(value: str) -> str:
    workspace = "/workspace"
    lexical = os.path.abspath(value)
    if os.path.commonpath((workspace, lexical)) != workspace:
        fail("binary path escaped /workspace")
    current = workspace
    for component in os.path.relpath(lexical, workspace).split(os.sep):
        current = os.path.join(current, component)
        if os.path.islink(current):
            fail("symbolic links are forbidden in binary paths")
    resolved = os.path.realpath(lexical)
    if not os.path.isfile(resolved):
        fail("binary must be a regular non-symlink file")
    return resolved


parser = argparse.ArgumentParser()
parser.add_argument("binary")
parser.add_argument("--input", required=True)
parser.add_argument("--success-marker", required=True)
args = parser.parse_args()
encoded = args.input.encode("utf-8")
if len(encoded) > 256 or any(byte < 32 for byte in encoded):
    fail("candidate input must be printable and at most 256 bytes")
if not 1 <= len(args.success_marker) <= 128 or any(ord(c) < 32 for c in args.success_marker):
    fail("invalid success marker")
path = safe_binary(args.binary)
try:
    completed = subprocess.run([path], input=encoded + b"\n", capture_output=True,
                               timeout=5, check=False)
except subprocess.TimeoutExpired:
    fail("local validation timed out")
output = (completed.stdout + completed.stderr)[:65536]
decoded = output.decode("utf-8", errors="replace")
success = args.success_marker.encode() in output
print(json.dumps({"operation": "validate-input", "input_length": len(encoded),
                  "exit_code": completed.returncode, "success": success,
                  "success_marker": args.success_marker, "output": decoded}, sort_keys=True))
raise SystemExit(0 if success else 1)
