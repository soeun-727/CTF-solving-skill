#!/usr/bin/env python3
"""Emit a bounded static summary of an x86-64 ELF without executing it."""

import json
import os
import string
import sys

from pwn import ELF, context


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


def printable_strings(data: bytes, base: int, section: str) -> list[dict]:
    records = []
    start = None
    printable = set(string.printable.encode("ascii")) - {10, 11, 12, 13}
    for index, byte in enumerate(data + b"\0"):
        if byte in printable:
            start = index if start is None else start
        elif start is not None:
            chunk = data[start:index]
            if len(chunk) >= 4:
                records.append({"value": chunk[:256].decode("ascii", errors="replace"),
                                "address": base + start, "section": section})
            start = None
    return records


if len(sys.argv) != 2:
    fail("usage: inspect_rev.py /workspace/<binary>")
path = safe_binary(sys.argv[1])
context.log_level = "error"
try:
    elf = ELF(path, checksec=False)
except (OSError, ValueError) as exc:
    fail(f"ELF parsing failed: {exc}")
if elf.bits != 64 or elf.arch not in {"amd64", "x86-64"}:
    fail("only x86-64 ELF targets are supported")

strings = []
for name in (".rodata", ".data"):
    section = elf.get_section_by_name(name)
    if section is not None:
        strings.extend(printable_strings(section.data()[:1024 * 1024], int(section.header.sh_addr), name))

result = {"path": os.path.relpath(path, "/workspace"), "file_type": "ELF",
          "architecture": elf.arch, "bits": elf.bits, "endian": elf.endian,
          "entrypoint": int(elf.entry), "pie": bool(elf.pie), "stripped": bool(elf.stripped),
          "imports": sorted(set(elf.plt) | set(elf.got))[:1024],
          "symbols": sorted(elf.symbols)[:2048], "strings": strings[:2048]}
print(json.dumps(result, sort_keys=True))
