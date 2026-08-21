#!/usr/bin/env python3
"""Run a workspace-confined GDB/Pwndbg batch file with bounded output."""

import argparse
import json
import os
import subprocess

MAX_OUTPUT = 2 * 1024 * 1024


def workspace_file(value: str) -> str:
    workspace = "/workspace"
    lexical_path = os.path.abspath(value)
    if os.path.commonpath((workspace, lexical_path)) != workspace:
        raise argparse.ArgumentTypeError("path escaped /workspace")
    current = workspace
    for component in os.path.relpath(lexical_path, workspace).split(os.sep):
        current = os.path.join(current, component)
        if os.path.islink(current):
            raise argparse.ArgumentTypeError("symbolic links are forbidden in debugger paths")
    path = os.path.realpath(lexical_path)
    if not os.path.isfile(path):
        raise argparse.ArgumentTypeError("path must be a regular non-symlink file")
    return path


parser = argparse.ArgumentParser()
parser.add_argument("binary", type=workspace_file)
parser.add_argument("commands", type=workspace_file)
args = parser.parse_args()
command = [
    "gdb",
    "--quiet",
    "--batch",
    "-ex",
    "set debuginfod enabled off",
    f"--command={args.commands}",
    "--args",
    args.binary,
]

try:
    completed = subprocess.run(command, capture_output=True, timeout=30, check=False)
except subprocess.TimeoutExpired as exc:
    completed_stdout = exc.stdout or b""
    completed_stderr = exc.stderr or b""
    result = {
        "exit_code": None,
        "timed_out": True,
        "stdout": completed_stdout[:MAX_OUTPUT].decode("utf-8", "replace"),
        "stderr": completed_stderr[:MAX_OUTPUT].decode("utf-8", "replace"),
        "truncated": len(completed_stdout) > MAX_OUTPUT or len(completed_stderr) > MAX_OUTPUT,
    }
    print(json.dumps(result))
    raise SystemExit(124)

result = {
    "exit_code": completed.returncode,
    "timed_out": False,
    "stdout": completed.stdout[:MAX_OUTPUT].decode("utf-8", "replace"),
    "stderr": completed.stderr[:MAX_OUTPUT].decode("utf-8", "replace"),
    "truncated": len(completed.stdout) > MAX_OUTPUT or len(completed.stderr) > MAX_OUTPUT,
}
print(json.dumps(result))
