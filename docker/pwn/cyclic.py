#!/usr/bin/env python3
"""Bounded pwntools cyclic generation and offset lookup."""

import argparse
import json

from pwn import context, cyclic, cyclic_find

parser = argparse.ArgumentParser()
subcommands = parser.add_subparsers(dest="operation", required=True)
generate = subcommands.add_parser("generate")
generate.add_argument("length", type=int)
find = subcommands.add_parser("find")
find.add_argument("needle")
find.add_argument("--word-size", type=int, choices=(4, 8), default=4)
args = parser.parse_args()
context.log_level = "error"

if args.operation == "generate":
    if not 1 <= args.length <= 1_000_000:
        parser.error("length must be between 1 and 1000000")
    value = cyclic(args.length)
    print(json.dumps({"operation": "generate", "length": args.length, "pattern_hex": value.hex()}))
else:
    needle = args.needle.strip().lower()
    if needle.startswith("0x"):
        value = int(needle, 16)
    else:
        value = bytes.fromhex(needle)
    offset = cyclic_find(value, n=args.word_size)
    print(json.dumps({"operation": "find", "needle": args.needle, "offset": offset}))
