from pathlib import Path

from intentguard.engine.canonicalizer import canonicalize_path, is_sensitive_path


def test_workspace_path_is_allowed_and_env_file_matches(tmp_path: Path) -> None:
    target = tmp_path / ".env.local"
    target.write_text("x", encoding="utf-8")

    resolution = canonicalize_path(target, tmp_path)

    assert resolution.allowed
    assert is_sensitive_path(resolution.canonical_path, [".env*"])


def test_ssh_key_pattern_expands_home_directory(tmp_path: Path) -> None:
    ssh_key = tmp_path / ".ssh" / "id_rsa"
    ssh_key.parent.mkdir()
    ssh_key.write_text("key", encoding="utf-8")

    assert is_sensitive_path(str(ssh_key), ["~/.ssh/*"], home=str(tmp_path))


def test_symlink_to_outside_workspace_is_rejected(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    secret = outside / "secret.key"
    secret.write_text("secret", encoding="utf-8")
    link = workspace / "escape"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):
        return

    result = canonicalize_path(link, workspace)

    assert result.is_symlink
    assert result.escapes_workspace
    assert not result.allowed
