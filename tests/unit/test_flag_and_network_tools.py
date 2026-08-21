import pytest
from pydantic import ValidationError

from ctf_agent.models import RemoteTarget
from ctf_agent.tools import (
    AllowedEndpoint,
    ToolInputError,
    ToolPolicyError,
    authorize_remote,
    find_flag,
)


def test_find_flag_returns_earliest_verified_match():
    result = find_flag("noise flag{first} then DH{second}", (r"DH\{[^}]+\}", r"flag\{[^}]+\}"))
    assert result.matched is True
    assert result.value == "flag{first}"
    assert result.start == 6


def test_find_flag_handles_no_match():
    assert find_flag("nothing", (r"flag\{[^}]+\}",)).matched is False


def test_find_flag_rejects_invalid_pattern_and_large_input():
    with pytest.raises(ToolInputError):
        find_flag("text", ("[",))
    with pytest.raises(ToolInputError):
        find_flag("x" * 11, ("x",), max_text_chars=10)


def test_remote_requires_exact_allowlist_match():
    target = RemoteTarget(enabled=True, host="CTF.Example.", port=31337)
    allowed = (AllowedEndpoint(host="ctf.example", port=31337),)
    result = authorize_remote(target, allowed)
    assert result.authorized is True
    assert result.endpoint == allowed[0]


def test_remote_rejects_wrong_port_or_host():
    target = RemoteTarget(enabled=True, host="ctf.example", port=31338)
    allowed = (AllowedEndpoint(host="ctf.example", port=31337),)
    with pytest.raises(ToolPolicyError):
        authorize_remote(target, allowed)


def test_remote_disabled_never_authorizes():
    result = authorize_remote(RemoteTarget(), ())
    assert result.authorized is False


@pytest.mark.parametrize("host", ["https://ctf.example", "ctf.example/path", "bad host"])
def test_endpoint_rejects_url_or_invalid_hostname(host: str):
    with pytest.raises(ValidationError):
        AllowedEndpoint(host=host, port=443)

