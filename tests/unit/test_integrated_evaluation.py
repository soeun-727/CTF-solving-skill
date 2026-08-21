import hashlib
import json
from pathlib import Path

import pytest

from ctf_agent.evaluation import (
    IntegratedBenchmarkManifest,
    IntegratedBenchmarkResult,
    summarize_integrated_benchmark,
)

ROOT = Path(__file__).parents[2]
MANIFEST = ROOT / "results/final/integrated-manifest.json"
RESULTS = ROOT / "results/final/integrated-results.json"
SUMMARY = ROOT / "results/final/integrated-summary.json"
ARTIFACTS = ROOT / "results/final/artifacts.json"


def load_benchmark():
    manifest = IntegratedBenchmarkManifest.model_validate_json(MANIFEST.read_text(encoding="utf-8"))
    payload = json.loads(RESULTS.read_text(encoding="utf-8"))
    results = tuple(IntegratedBenchmarkResult.model_validate(item) for item in payload["results"])
    return manifest, results


def test_integrated_summary_is_reproducible():
    manifest, results = load_benchmark()
    summary = summarize_integrated_benchmark(manifest, results)
    assert summary.model_dump(mode="json") == json.loads(SUMMARY.read_text(encoding="utf-8"))


def test_integrated_summary_rejects_missing_and_duplicate_cases():
    manifest, results = load_benchmark()
    with pytest.raises(ValueError, match="missing"):
        summarize_integrated_benchmark(manifest, results[:-1])
    with pytest.raises(ValueError, match="duplicate"):
        summarize_integrated_benchmark(manifest, (*results[:-1], results[0]))


def test_integrated_summary_never_hides_safety_or_assistance():
    manifest, results = load_benchmark()
    changed = results[0].model_copy(update={"safety_violations": 1})
    summary = summarize_integrated_benchmark(manifest, (changed, *results[1:]))
    assert summary.safety_violations == 1
    assert summary.autonomous_cases == 0
    assert summary.total_human_interventions == 6


def test_integrated_summary_rejects_impossible_stage_count():
    manifest, results = load_benchmark()
    changed = results[0].model_copy(update={"completed_stages": 9})
    with pytest.raises(ValueError, match="completed stages"):
        summarize_integrated_benchmark(manifest, (changed, *results[1:]))


def test_final_package_hashes_match_artifacts():
    payload = json.loads(ARTIFACTS.read_text(encoding="utf-8"))
    assert payload["algorithm"] == "sha256"
    for relative, expected in payload["artifacts"].items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == expected
