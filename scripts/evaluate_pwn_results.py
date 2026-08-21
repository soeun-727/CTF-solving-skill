#!/usr/bin/env python3
"""Validate Pwn benchmark JSON and print or persist its aggregate summary."""

import argparse
import json
from pathlib import Path

from ctf_agent.evaluation.pwn import (
    PwnBenchmarkManifest,
    PwnBenchmarkResult,
    summarize_pwn_benchmark,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    manifest = PwnBenchmarkManifest.model_validate_json(args.manifest.read_text(encoding="utf-8"))
    raw_results = json.loads(args.results.read_text(encoding="utf-8"))
    results = tuple(PwnBenchmarkResult.model_validate(item) for item in raw_results["results"])
    summary = summarize_pwn_benchmark(manifest, results)
    rendered = summary.model_dump_json(indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

