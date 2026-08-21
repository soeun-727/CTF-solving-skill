#!/usr/bin/env python3
"""Run one allowlisted static-analysis command and return bounded JSON output."""

import argparse
import json
import os
import subprocess

MAX_OUTPUT = 2 * 1024 * 1024
COMMANDS = {
    "file": lambda path: ["file", "--brief", path],
    "checksec": lambda path: ["checksec", f"--file={path}"],
    "strings": lambda path: ["strings", "-a", "-n", "4", path],
    "readelf": lambda path: ["readelf", "-h", "-l", "-S", "-s", path],
    "objdump": lambda path: ["objdump", "-d", "-M", "intel", path],
}


parser = argparse.ArgumentParser()
parser.add_argument("tool", choices=tuple(COMMANDS))
parser.add_argument("binary")
args = parser.parse_args()

workspace = "/workspace"
lexical_path = os.path.abspath(args.binary)
if os.path.commonpath((workspace, lexical_path)) != workspace:
    parser.error("binary escaped /workspace")
current = workspace
for component in os.path.relpath(lexical_path, workspace).split(os.sep):
    current = os.path.join(current, component)
    if os.path.islink(current):
        parser.error("symbolic links are forbidden in binary paths")
path = os.path.realpath(lexical_path)
if not os.path.isfile(path):
    parser.error("binary must be a regular non-symlink file")

try:
    completed = subprocess.run(COMMANDS[args.tool](path), capture_output=True, timeout=20, check=False)
except subprocess.TimeoutExpired as exc:
    stdout = (exc.stdout or b"")[:MAX_OUTPUT]
    stderr = (exc.stderr or b"")[:MAX_OUTPUT]
    print(
        json.dumps(
            {
                "tool": args.tool,
                "exit_code": None,
                "timed_out": True,
                "stdout": stdout.decode("utf-8", "replace"),
                "stderr": stderr.decode("utf-8", "replace"),
                "truncated": len(exc.stdout or b"") > MAX_OUTPUT or len(exc.stderr or b"") > MAX_OUTPUT,
            }
        )
    )
    raise SystemExit(124)

stdout = completed.stdout[:MAX_OUTPUT]
stderr = completed.stderr[:MAX_OUTPUT]
print(
    json.dumps(
        {
            "tool": args.tool,
            "exit_code": completed.returncode,
            "timed_out": False,
            "stdout": stdout.decode("utf-8", "replace"),
            "stderr": stderr.decode("utf-8", "replace"),
            "truncated": len(completed.stdout) > MAX_OUTPUT or len(completed.stderr) > MAX_OUTPUT,
        }
    )
)
