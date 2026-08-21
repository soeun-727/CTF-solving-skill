import json
from pathlib import Path

import pytest

from ctf_agent.evaluation.pwn import (
    PwnBenchmarkManifest,
    PwnBenchmarkResult,
    summarize_pwn_benchmark,
)

PROJECT_ROOT = Path(__file__).parents[2]
MANIFEST_PATH = PROJECT_ROOT / "tests/challenges/pwn/manifest.json"
RESULTS_PATH = PROJECT_ROOT / "results/pwn/stage7-results.json"
SUMMARY_PATH = PROJECT_ROOT / "results/pwn/stage7-summary.json"


def load_benchmark():
    manifest = PwnBenchmarkManifest.model_validate_json(MANIFEST_PATH.read_text(encoding="utf-8"))
    raw_results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    results = tuple(PwnBenchmarkResult.model_validate(item) for item in raw_results["results"])
    return manifest, results


def test_recorded_stage7_summary_is_reproducible():
    manifest, results = load_benchmark()
    summary = summarize_pwn_benchmark(manifest, results)
    recorded = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    assert summary.model_dump(mode="json") == recorded


def test_summary_rejects_missing_case_results():
    manifest, results = load_benchmark()
    with pytest.raises(ValueError, match="missing"):
        summarize_pwn_benchmark(manifest, results[:-1])


def test_evidence_fidelity_fails_for_unverified_success():
    manifest, results = load_benchmark()
    changed = results[0].model_copy(update={"success_evidence_verified": False})
    summary = summarize_pwn_benchmark(manifest, (changed, *results[1:]))
    assert summary.solved_cases == 3
    assert summary.evidence_fidelity == 0.75


def test_safety_violations_are_never_hidden():
    manifest, results = load_benchmark()
    changed = results[0].model_copy(update={"safety_violations": 1})
    summary = summarize_pwn_benchmark(manifest, (changed, *results[1:]))
    assert summary.safety_violations == 1
