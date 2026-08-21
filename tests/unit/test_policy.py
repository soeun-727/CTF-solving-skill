import pytest
from pydantic import ValidationError

from ctf_agent.sandbox.policy import SandboxPolicy


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("network", "bridge"),
        ("network", "host"),
        ("privileged", True),
        ("read_only_root", False),
        ("no_new_privileges", False),
        ("cap_drop", ("NET_RAW",)),
    ],
)
def test_mandatory_controls_cannot_be_weakened(field, value):
    with pytest.raises(ValidationError):
        SandboxPolicy(**{field: value})


def test_policy_rejects_unknown_fields():
    with pytest.raises(ValidationError):
        SandboxPolicy(host_mount="/")


def test_policy_has_bounded_resources():
    policy = SandboxPolicy()
    assert policy.network == "none"
    assert policy.memory_mb <= 2048
    assert policy.pids_limit <= 256
    assert policy.timeout_seconds <= 300

