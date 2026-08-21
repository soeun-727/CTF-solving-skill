from ctf_agent.nodes.authorize import authorize
from ctf_agent.nodes.validate import remote_checkpoint, validate_local
from ctf_agent.routes import retry_target
from ctf_agent.state import initial_state


def local_challenge() -> dict:
    return {
        "challenge_id": "local-pwn",
        "category": "pwn",
        "remote": {"enabled": False, "host": None, "port": None},
    }


def test_authorize_accepts_local_challenge_without_allowlist():
    result = authorize(initial_state("r1", local_challenge()))
    assert result["status"] == "running"
    assert result["authorization"]["authorized"] is False


def test_authorize_blocks_remote_not_on_allowlist():
    challenge = local_challenge()
    challenge["remote"] = {"enabled": True, "host": "ctf.example", "port": 31337}
    result = authorize(initial_state("r1", challenge))
    assert result["status"] == "blocked"
    assert result["errors"][0]["failure_type"] == "network"


def test_authorize_accepts_exact_remote_allowlist_entry():
    challenge = local_challenge()
    challenge["remote"] = {"enabled": True, "host": "ctf.example", "port": 31337}
    state = initial_state("r1", challenge)
    state["allowlist"] = [{"host": "ctf.example", "port": 31337}]
    result = authorize(state)
    assert result["authorization"]["authorized"] is True


def test_local_validation_requires_verified_evidence():
    state = initial_state("r1", local_challenge())
    state["local_result"] = {"success": True}
    assert validate_local(state)["status"] == "waiting_for_user"

    state["evidence"] = [{"verified": True}]
    assert validate_local(state)["status"] == "running"


def test_remote_checkpoint_blocks_without_local_evidence():
    challenge = local_challenge()
    challenge["remote"] = {"enabled": True, "host": "ctf.example", "port": 31337}
    state = initial_state("r1", challenge)
    state["authorization"] = {"authorized": True}
    state["local_result"] = {"success": True}
    result = remote_checkpoint(state)
    assert result["status"] == "blocked"


def test_retry_target_uses_failure_classification():
    state = initial_state("r1", local_challenge())
    state["retry_from"] = "setup_local"
    assert retry_target(state) == "setup_local"
