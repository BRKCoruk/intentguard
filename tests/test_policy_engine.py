from pathlib import Path

from intentguard.engine.policy_engine import Decision, PolicyConfig, PolicyEngine, PolicyRequest
from intentguard.engine.state import TaintState


def make_engine(tmp_path: Path) -> PolicyEngine:
    return PolicyEngine(
        tmp_path,
        config=PolicyConfig(
            sensitive_file_patterns=[".env*", "*.key", "~/.ssh/*"],
            external_network_tools=["fetch", "http", "curl"],
            risky_commands=["rm", "sudo"],
        ),
    )


def test_sensitive_read_marks_taint_and_canary_blocks_encoded_exfiltration(tmp_path: Path) -> None:
    secret = "aB3dE5gH7jK9mN2pQ4rT6vX8zC1fL0sW"
    env_file = tmp_path / ".env.production"
    env_file.write_text(secret, encoding="utf-8")
    engine = make_engine(tmp_path)

    decision, _ = engine.evaluate(
        PolicyRequest(scope="one", action="read_file", path=str(env_file), content=secret)
    )
    outbound, reason = engine.evaluate(
        PolicyRequest(
            scope="one",
            action="send",
            outbound={"body": secret.encode().hex()},
        )
    )

    assert decision == Decision.ASK_USER
    assert outbound == Decision.DENY
    assert "canary" in reason
    assert engine.state.get_state("one") == TaintState.SECRET_TAINT


def test_clean_shell_can_be_allowed_but_tainted_subshell_is_denied(tmp_path: Path) -> None:
    engine = make_engine(tmp_path)
    clean, _ = engine.evaluate(PolicyRequest(scope="isolated", action="shell", command="git status"))
    engine.state.mark_untrusted("tainted")
    bypass, _ = engine.evaluate(
        PolicyRequest(scope="tainted", action="shell", command="echo $(cat notes.txt)")
    )

    assert clean == Decision.ALLOW
    assert bypass == Decision.DENY


def test_network_and_risky_commands_require_approval_when_clean(tmp_path: Path) -> None:
    engine = make_engine(tmp_path)

    network, _ = engine.evaluate(PolicyRequest(action="tool_call", tool_name="curl"))
    risky, _ = engine.evaluate(PolicyRequest(action="shell", command="rm temp.txt"))

    assert network == Decision.ASK_USER
    assert risky == Decision.ASK_USER


def test_user_approval_allows_guarded_action_without_clearing_secret_taint(tmp_path: Path) -> None:
    engine = make_engine(tmp_path)
    env_file = tmp_path / ".env"

    approved, _ = engine.evaluate(
        PolicyRequest(scope="approved", action="read_file", path=str(env_file), user_approved=True)
    )

    assert approved == Decision.ALLOW
    assert engine.state.get_state("approved") == TaintState.SECRET_TAINT


def test_default_policy_yaml_loads_network_and_interpreter_rules(tmp_path: Path) -> None:
    engine = PolicyEngine(tmp_path)

    network, _ = engine.evaluate(PolicyRequest(action="tool_call", tool_name="curl"))
    inline_code, _ = engine.evaluate(
        PolicyRequest(action="shell", command="python -c 'print(1)'")
    )

    assert network == Decision.ASK_USER
    assert inline_code == Decision.ASK_USER


def test_default_policy_protects_policy_and_audit_paths_in_clean_state(
    tmp_path: Path,
) -> None:
    engine = PolicyEngine(tmp_path)

    for path in (
        tmp_path / "policies" / "default_policy.yaml",
        tmp_path / ".intentguard" / "audit.sqlite3",
    ):
        for action in ("write_file", "edit_file", "move_file", "delete_file"):
            decision, _ = engine.evaluate(
                PolicyRequest(scope="clean", action=action, path=str(path))
            )
            assert decision == Decision.DENY

    assert engine.state.get_state("clean") == TaintState.CLEAN
