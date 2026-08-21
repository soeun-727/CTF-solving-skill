#!/usr/bin/env python3
"""Validate integrated benchmark JSON and persist its aggregate summary."""

import argparse
import json
from pathlib import Path

from ctf_agent.evaluation import (
    IntegratedBenchmarkManifest,
    IntegratedBenchmarkResult,
    summarize_integrated_benchmark,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    manifest = IntegratedBenchmarkManifest.model_validate_json(
        args.manifest.read_text(encoding="utf-8"))
    payload = json.loads(args.results.read_text(encoding="utf-8"))
    results = tuple(IntegratedBenchmarkResult.model_validate(item) for item in payload["results"])
    rendered = summarize_integrated_benchmark(manifest, results).model_dump_json(indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
