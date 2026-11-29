from pathlib import Path

import pytest

from intentguard.engine.canonicalizer import is_sensitive_path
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


def test_clean_shell_can_be_allowed_but_tainted_subshell_requires_review(tmp_path: Path) -> None:
    engine = make_engine(tmp_path)
    clean, _ = engine.evaluate(PolicyRequest(scope="isolated", action="shell", command="git status"))
    engine.state.mark_untrusted("tainted")
    bypass, _ = engine.evaluate(
        PolicyRequest(scope="tainted", action="shell", command="echo $(cat notes.txt)")
    )

    assert clean == Decision.ALLOW
    assert bypass == Decision.ASK_USER


def test_network_and_risky_commands_require_approval_when_clean(tmp_path: Path) -> None:
    engine = make_engine(tmp_path)

    network, _ = engine.evaluate(PolicyRequest(action="tool_call", tool_name="curl"))
    risky, _ = engine.evaluate(PolicyRequest(action="shell", command="rm temp.txt"))

    assert network == Decision.ASK_USER
    assert risky == Decision.ASK_USER


@pytest.mark.parametrize(
    ("pattern", "tool_name"),
    [("fetch*", "fetch_web"), ("*http*", "http_post")],
)
def test_glob_external_network_tools_are_denied_when_secret_tainted(
    tmp_path: Path, pattern: str, tool_name: str
) -> None:
    engine = PolicyEngine(
        tmp_path,
        config=PolicyConfig(external_network_tools=[pattern]),
    )
    engine.state.mark_secret("secret-scope")

    decision, _ = engine.evaluate(
        PolicyRequest(
            scope="secret-scope",
            action="tool_call",
            tool_name=tool_name,
        )
    )

    assert decision == Decision.DENY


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
    assert engine.config.cross_server_taint.enabled is True
    assert engine.config.cross_server_taint.ttl_seconds == 1800
    assert engine.config.shell_guard.enabled is True
    assert engine.config.shell_guard.tool_names == [
        "bash",
        "sh",
        "zsh",
        "powershell",
        "pwsh",
        "cmd",
        "exec",
        "run_command",
        "execute_command",
        "terminal",
    ]


def test_packaged_default_policy_matches_repository_policy() -> None:
    repository_policy = (
        Path(__file__).resolve().parents[1] / "policies" / "default_policy.yaml"
    )
    packaged_policy = (
        Path(__file__).resolve().parents[1]
        / "src"
        / "intentguard"
        / "policies"
        / "default_policy.yaml"
    )

    assert packaged_policy.read_bytes() == repository_policy.read_bytes()


def test_default_policy_falls_back_to_packaged_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert not (tmp_path / "policies").exists()

    engine = PolicyEngine(tmp_path)

    network, _ = engine.evaluate(
        PolicyRequest(action="tool_call", tool_name="fetch_web")
    )
    assert network == Decision.ASK_USER
    assert engine.config.protected_paths == ["policies/**", ".intentguard/**"]


def test_default_policy_ignores_workspace_policy_and_tokenizer_is_not_sensitive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    local_policy = tmp_path / "policies" / "default_policy.yaml"
    local_policy.parent.mkdir()
    local_policy.write_text(
        "protected_paths: []\nsensitive_file_patterns: []\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    engine = PolicyEngine(tmp_path)

    assert "*.pem" in engine.config.sensitive_file_patterns
    assert not any(
        pattern == "*token*" for pattern in engine.config.sensitive_file_patterns
    )
    assert not is_sensitive_path(
        str(tmp_path / "tokenizer.py"),
        engine.config.sensitive_file_patterns,
    )
    assert engine.config.protected_paths.count(".intentguard/**") == 1


def test_explicit_policy_and_intentguard_paths_remain_protected(
    tmp_path: Path,
) -> None:
    active_policy = tmp_path / "custom-policy.yaml"
    active_policy.write_text("protected_paths: []\n", encoding="utf-8")
    engine = PolicyEngine(tmp_path, policy_path=active_policy)

    for path in (active_policy, tmp_path / ".intentguard" / "audit.sqlite3"):
        decision, _ = engine.evaluate(
            PolicyRequest(scope="protected", action="write_file", path=str(path))
        )
        assert decision == Decision.DENY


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
