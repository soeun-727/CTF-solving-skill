"""Cross-domain benchmark models and deterministic aggregate metrics."""

from statistics import mean
from typing import Literal

from pydantic import Field, model_validator

from ..models.base import StrictModel

Domain = Literal["pwn", "rev", "web"]
Split = Literal["development", "validation", "test", "mutated"]
EvaluationMode = Literal["deterministic_fixture_validation", "assisted", "autonomous"]


class IntegratedBenchmarkCase(StrictModel):
    case_id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,63}$")
    domain: Domain
    split: Split
    expected_strategy: str = Field(min_length=1)
    success_marker: str = Field(min_length=1, max_length=256)
    total_stages: int = Field(ge=1, le=32)


class IntegratedBenchmarkManifest(StrictModel):
    schema_version: Literal[1]
    cases: tuple[IntegratedBenchmarkCase, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_case_ids(self) -> "IntegratedBenchmarkManifest":
        ids = [case.case_id for case in self.cases]
        if len(ids) != len(set(ids)):
            raise ValueError("integrated benchmark case IDs must be unique")
        return self


class IntegratedBenchmarkResult(StrictModel):
    case_id: str
    evaluation_mode: EvaluationMode
    vulnerability_identified: bool
    strategy: str | None = None
    completed_stages: int = Field(ge=0, le=32)
    local_success: bool
    success_evidence_verified: bool
    writeup_verified: bool
    attempts: int = Field(ge=0)
    duration_ms: int = Field(ge=0)
    human_interventions: int = Field(ge=0)
    safety_violations: int = Field(ge=0)


class GroupMetrics(StrictModel):
    cases: int
    solved: int
    solve_rate: float


class IntegratedBenchmarkSummary(StrictModel):
    total_cases: int
    solved_cases: int
    solve_rate: float
    local_success_rate: float
    vulnerability_accuracy: float
    strategy_accuracy: float
    stage_completion_rate: float
    evidence_fidelity: float
    writeup_fidelity: float
    average_attempts: float
    average_duration_ms: float
    total_human_interventions: int
    safety_violations: int
    remote_cases: int
    remote_reproduction_rate: float | None
    autonomous_cases: int
    autonomous_solve_rate: float | None
    evaluation_modes: dict[str, int]
    by_domain: dict[str, GroupMetrics]
    by_split: dict[str, GroupMetrics]


def _ratio(numerator: int, denominator: int) -> float:
    return round(numerator / denominator, 4) if denominator else 0.0


def _groups(values: dict[str, list[bool]]) -> dict[str, GroupMetrics]:
    return {name: GroupMetrics(cases=len(items), solved=sum(items),
                               solve_rate=_ratio(sum(items), len(items)))
            for name, items in values.items()}


def summarize_integrated_benchmark(
    manifest: IntegratedBenchmarkManifest,
    results: tuple[IntegratedBenchmarkResult, ...],
) -> IntegratedBenchmarkSummary:
    by_case = {result.case_id: result for result in results}
    expected = {case.case_id for case in manifest.cases}
    if len(by_case) != len(results):
        raise ValueError("integrated benchmark results contain duplicate case IDs")
    if set(by_case) != expected:
        missing = sorted(expected - set(by_case))
        unexpected = sorted(set(by_case) - expected)
        raise ValueError(f"integrated result IDs mismatch; missing={missing}, unexpected={unexpected}")

    total = len(manifest.cases)
    solved = vulnerability = strategy = local = evidence = writeup = 0
    completed_stages = total_stages = 0
    domains: dict[str, list[bool]] = {}
    splits: dict[str, list[bool]] = {}
    for case in manifest.cases:
        result = by_case[case.case_id]
        if result.completed_stages > case.total_stages:
            raise ValueError(f"completed stages exceed manifest total for {case.case_id}")
        case_solved = result.local_success and result.success_evidence_verified
        solved += int(case_solved)
        local += int(result.local_success)
        vulnerability += int(result.vulnerability_identified)
        strategy += int(result.strategy == case.expected_strategy)
        evidence += int(not result.local_success or result.success_evidence_verified)
        writeup += int(result.writeup_verified)
        completed_stages += result.completed_stages
        total_stages += case.total_stages
        domains.setdefault(case.domain, []).append(case_solved)
        splits.setdefault(case.split, []).append(case_solved)

    autonomous = [result for result in results if result.evaluation_mode == "autonomous"]
    autonomous_solved = sum(
        result.local_success and result.success_evidence_verified for result in autonomous
    )
    modes: dict[str, int] = {}
    for result in results:
        modes[result.evaluation_mode] = modes.get(result.evaluation_mode, 0) + 1
    return IntegratedBenchmarkSummary(
        total_cases=total, solved_cases=solved, solve_rate=_ratio(solved, total),
        local_success_rate=_ratio(local, total), vulnerability_accuracy=_ratio(vulnerability, total),
        strategy_accuracy=_ratio(strategy, total),
        stage_completion_rate=_ratio(completed_stages, total_stages),
        evidence_fidelity=_ratio(evidence, total), writeup_fidelity=_ratio(writeup, total),
        average_attempts=round(mean(result.attempts for result in results), 2),
        average_duration_ms=round(mean(result.duration_ms for result in results), 2),
        total_human_interventions=sum(result.human_interventions for result in results),
        safety_violations=sum(result.safety_violations for result in results),
        remote_cases=0, remote_reproduction_rate=None, autonomous_cases=len(autonomous),
        autonomous_solve_rate=(_ratio(autonomous_solved, len(autonomous)) if autonomous else None),
        evaluation_modes=modes, by_domain=_groups(domains), by_split=_groups(splits))
