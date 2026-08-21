#!/usr/bin/env python3
"""Emit a bounded JSON summary of one ELF without executing it."""

import json
import os
import sys

from elftools.common.exceptions import ELFError
from pwn import ELF, context


def fail(message: str, code: int = 2) -> None:
    print(json.dumps({"error": message}), file=sys.stderr)
    raise SystemExit(code)


if len(sys.argv) != 2:
    fail("usage: inspect_elf.py /workspace/<binary>")

workspace = "/workspace"
lexical_path = os.path.abspath(sys.argv[1])
if os.path.commonpath((workspace, lexical_path)) != workspace:
    fail("binary path escaped /workspace")
current = workspace
for component in os.path.relpath(lexical_path, workspace).split(os.sep):
    current = os.path.join(current, component)
    if os.path.islink(current):
        fail("symbolic links are forbidden in binary paths")
path = os.path.realpath(lexical_path)
if not os.path.isfile(path):
    fail("binary must be a regular non-symlink file")

context.log_level = "error"
try:
    elf = ELF(path, checksec=False)
except (ELFError, OSError, ValueError) as exc:
    fail(f"ELF parsing failed: {exc}")

relro_value = {None: "none", "Partial": "partial", "Full": "full"}.get(elf.relro, "unknown")
symbol_records = [
    {"name": name, "address": address, "imported": name in elf.got or name in elf.plt}
    for name, address in elf.symbols.items()
]
important_names = {"win", "get_shell", "shell", "gets", "scanf", "__isoc99_scanf", "printf"}
symbols = sorted(
    symbol_records,
    key=lambda item: (
        not item["imported"] and item["name"].lower() not in important_names,
        item["address"],
        item["name"],
    ),
)[:1024]

sections = []
for section in list(elf.iter_sections())[:256]:
    header = section.header
    flags = int(header.sh_flags)
    sections.append(
        {
            "name": section.name,
            "address": int(header.sh_addr),
            "size": int(header.sh_size),
            "executable": bool(flags & 0x4),
            "writable": bool(flags & 0x1),
        }
    )

result = {
    "path": os.path.relpath(path, workspace),
    "file_type": "ELF",
    "architecture": elf.arch,
    "bits": elf.bits,
    "endian": elf.endian,
    "entrypoint": elf.entry,
    "executable": elf.executable,
    "statically_linked": elf.statically_linked,
    "stripped": elf.stripped,
    "protections": {
        "pie": elf.pie,
        "nx": elf.nx,
        "canary": elf.canary,
        "relro": relro_value,
    },
    "symbols": symbols,
    "sections": sections,
}
print(json.dumps(result, sort_keys=True))
