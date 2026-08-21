from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from ctf_agent.models import (
    ChallengeInput,
    Evidence,
    ExploitAttempt,
    Hypothesis,
    RemoteTarget,
    SolverOutput,
)


def test_challenge_input_accepts_assisted_local_pwn():
    challenge = ChallengeInput(
        challenge_id="dreamhack-example",
        category="pwn",
        artifacts=(Path("prob"),),
    )
    assert challenge.remote.enabled is False
    assert challenge.constraints.max_attempts == 10


def test_enabled_remote_requires_complete_address():
    with pytest.raises(ValidationError):
        RemoteTarget(enabled=True, host="ctf.example")


def test_disabled_remote_rejects_latent_address():
    with pytest.raises(ValidationError):
        RemoteTarget(enabled=False, host="ctf.example", port=31337)


def test_invalid_flag_regex_is_rejected_at_input_boundary():
    with pytest.raises(ValidationError):
        ChallengeInput(challenge_id="bad-regex", category="pwn", flag_patterns=("[",))


def test_hypothesis_confidence_is_bounded():
    with pytest.raises(ValidationError):
        Hypothesis(
            hypothesis_id="h1",
            statement="stack overflow",
            confidence=1.1,
            status="proposed",
            validation_method="cyclic pattern",
        )


def test_attempt_and_evidence_round_trip():
    attempt = ExploitAttempt(
        attempt_id="a1",
        target="local",
        exploit_path=Path("exploit.py"),
        started_at=datetime.now(UTC),
        duration_ms=12,
        exit_code=0,
        stdout_path=Path("stdout.log"),
        stderr_path=Path("stderr.log"),
        result="success",
    )
    evidence = Evidence(
        evidence_id="e1",
        evidence_type="target_function",
        source_attempt_id=attempt.attempt_id,
        value="win reached",
        verified=True,
    )
    output = SolverOutput(status="success", evidence=(evidence,))
    assert output.evidence[0].verified is True


def test_models_reject_unknown_fields():
    with pytest.raises(ValidationError):
        Evidence(
            evidence_id="e1",
            evidence_type="shell",
            source_attempt_id="a1",
            value="uid=1000",
            verified=True,
            invented=True,
        )

