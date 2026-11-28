"""Public smoke tests for PAM stack parsing and evaluation."""

from __future__ import annotations

from pamstack import batch_run, check_args, parse_config, resolve_stack, run


def test_bracketed_control_flags_keep_their_names() -> None:
    config = parse_config("service login\nauth [success=done default=bad] pam_deny.so\n")
    assert config[0]["control"] == {"success": "done", "default": "bad"}
    plain = parse_config("service login\nauth requisite pam_deny.so\n")
    assert plain[0]["control"] == "requisite"


def test_stack_keeps_configuration_order() -> None:
    text = (
        "service login\n"
        "auth required pam_a.so\n"
        "auth sufficient pam_b.so\n"
        "auth optional pam_c.so\n"
    )
    stack = resolve_stack("login", parse_config(text))
    assert [entry["module"] for entry in stack] == ["pam_a.so", "pam_b.so", "pam_c.so"]


def test_sufficient_success_short_circuits() -> None:
    text = "service login\nauth sufficient pam_ok.so\nauth required pam_bad.so\n"
    stack = resolve_stack("login", parse_config(text))
    result = run(stack, {"outcomes": {"pam_ok.so": "pass", "pam_bad.so": "fail"}})
    assert result["granted"] is True
    assert [entry["module"] for entry in result["trail"]] == ["pam_ok.so"]


def test_requisite_failure_stops_the_stack() -> None:
    text = "service login\nauth requisite pam_gate.so\nauth sufficient pam_ok.so\n"
    stack = resolve_stack("login", parse_config(text))
    result = run(stack, {"outcomes": {"pam_gate.so": "fail", "pam_ok.so": "pass"}})
    assert result["granted"] is False
    assert result["reason"] == "requisite-failed"
    assert len(result["trail"]) == 1


def test_unknown_module_arguments_are_reported() -> None:
    policy = {"pam_unix.so": {"allowed": ["nullok"], "max": 2}}
    assert check_args("pam_unix.so", ["nullok", "bogus"], policy) == ["unknown-arg:bogus"]
    assert check_args("pam_missing.so", [], policy) == ["unknown-module:pam_missing.so"]
    assert batch_run([{"stack": [], "ctx": {}}]) == [
        {"granted": True, "reason": "no-failure", "trail": []}
    ]