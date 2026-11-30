"""Semantic inspection of shell-like command strings."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from intentguard.engine.shell_ast import analyze_shell

_CHAIN_OPERATORS = {"|", "||", "&&", ";", "&"}
_PATH_COMMANDS = {
    "base64",
    "cat",
    "certutil",
    "chmod",
    "chown",
    "copy-item",
    "cp",
    "del",
    "erase",
    "file",
    "get-content",
    "head",
    "less",
    "more",
    "move-item",
    "mv",
    "open",
    "readlink",
    "remove-item",
    "rm",
    "set-content",
    "stat",
    "tail",
    "tee",
    "touch",
    "type",
    "xxd",
}
_SHELLS = {"bash", "sh", "zsh", "cmd", "powershell", "pwsh"}
_SHELL_COMMAND_FLAGS = {"-c", "/c", "-command", "--command"}
_COMMAND_WRAPPERS = {
    "command",
    "doas",
    "env",
    "ionice",
    "nice",
    "nohup",
    "stdbuf",
    "sudo",
    "time",
    "timeout",
    "xargs",
}
_WRAPPER_OPTIONS_WITH_VALUES = {
    "sudo": {"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt"},
    "doas": {"-u", "--user"},
    "env": {"-u", "--unset", "-C", "--chdir"},
    "ionice": {"-c", "-n", "-p", "-t", "-u"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {
        "-i",
        "-o",
        "-e",
        "--input",
        "--output",
        "--error",
    },
    "time": {"-f", "--format", "-o", "--output"},
    "timeout": {"-k", "--kill-after", "-s", "--signal"},
    "xargs": {
        "-a",
        "--arg-file",
        "-d",
        "--delimiter",
        "-E",
        "--eof",
        "-I",
        "--replace",
        "-L",
        "--max-lines",
        "-n",
        "--max-args",
        "-P",
        "--max-procs",
        "-s",
        "--max-chars",
    },
}
_PATH_SUFFIXES = {
    ".cfg",
    ".conf",
    ".crt",
    ".db",
    ".env",
    ".ini",
    ".json",
    ".key",
    ".log",
    ".pem",
    ".pfx",
    ".p12",
    ".py",
    ".sh",
    ".sqlite",
    ".sqlite3",
    ".token",
    ".txt",
    ".yaml",
    ".yml",
}
_SENSITIVE_BASENAMES = {
    ".env",
    "id_rsa",
    "id_ed25519",
}
_FALLBACK_TOKEN = re.compile(r"""(?:'[^']*'|"[^"]*"|\\.|[^\s])+""")


@dataclass(frozen=True)
class ShellCommandAnalysis:
    binary: str | None
    binaries: tuple[str, ...]
    high_risk_binaries: tuple[str, ...]
    extracted_paths: tuple[str, ...]
    has_chaining: bool
    parse_error: str | None


def analyze_command(
    command: str,
    high_risk_binaries: set[str] | None = None,
    _depth: int = 0,
) -> ShellCommandAnalysis:
    """Split a command safely and extract executable, paths, and shell operators."""
    try:
        split_tokens = shlex.split(command, posix=True)
        parse_error = None
    except ValueError as error:
        split_tokens = _fallback_split(command)
        parse_error = str(error)

    syntax = analyze_shell(command)
    tokens = syntax.tokens if syntax.parse_error is None else tuple(split_tokens)
    if not tokens:
        tokens = tuple(split_tokens)

    binaries: list[str] = []
    paths: list[str] = []
    command_positions = {0} if tokens else set()
    has_chaining = syntax.has_pipe or syntax.has_subshell or syntax.has_redirect
    for index, token in enumerate(tokens):
        if token in _CHAIN_OPERATORS:
            has_chaining = True
            if index + 1 < len(tokens):
                command_positions.add(index + 1)

    for index in sorted(command_positions):
        token = tokens[index]
        if token and token not in _CHAIN_OPERATORS:
            binary = _binary_name(token)
            if binary:
                binaries.append(binary)
                if binary in _COMMAND_WRAPPERS:
                    wrapped_tokens = tokens
                    wrapped_start = index + 1
                    wrapped_by = binary
                    while wrapped_by in _COMMAND_WRAPPERS:
                        wrapped = _wrapped_binary(
                            wrapped_tokens, wrapped_start, wrapped_by
                        )
                        if wrapped is None:
                            break
                        binaries.append(wrapped)
                        wrapped_index = next(
                            (
                                position
                                for position in range(wrapped_start, len(wrapped_tokens))
                                if _binary_name(wrapped_tokens[position]) == wrapped
                            ),
                            None,
                        )
                        if wrapped_index is None:
                            break
                        command_positions.add(wrapped_index)
                        wrapped_by = wrapped
                        wrapped_start = wrapped_index + 1

    path_command_positions = {
        index
        for index in command_positions
        if _binary_name(tokens[index]) in _PATH_COMMANDS
    }
    active_command = -1
    for index, token in enumerate(tokens):
        if index in command_positions:
            active_command = index
            if _is_path_argument(token):
                path = _normalize_path_argument(token)
                if path and path not in paths:
                    paths.append(path)
            continue
        if token in _CHAIN_OPERATORS or token in {">", ">>", "<", "<<", "2>", "2>>"}:
            continue
        if _is_path_argument(token) or (
            active_command in path_command_positions
            and not token.startswith("-")
            and "://" not in token
        ):
            path = _normalize_path_argument(token)
            if path and path not in paths:
                paths.append(path)

    nested_binaries, nested_paths, nested_chaining = _nested_shell_analysis(
        tokens, high_risk_binaries or set(), depth=_depth
    )
    for binary in nested_binaries:
        if binary not in binaries:
            binaries.append(binary)
    for path in nested_paths:
        if path not in paths:
            paths.append(path)
    has_chaining = has_chaining or nested_chaining or parse_error is not None

    high_risk = {name.lower() for name in (high_risk_binaries or set())}
    found_high_risk = tuple(name for name in binaries if name in high_risk)
    selected_binary = found_high_risk[0] if found_high_risk else (
        binaries[0] if binaries else None
    )
    return ShellCommandAnalysis(
        binary=selected_binary,
        binaries=tuple(binaries),
        high_risk_binaries=found_high_risk,
        extracted_paths=tuple(paths),
        has_chaining=has_chaining,
        parse_error=parse_error or syntax.parse_error,
    )


def is_secret_taint_risky(command: str, analysis: ShellCommandAnalysis) -> bool:
    """Detect sensitive command families that must not run in a secret-tainted scope."""
    tokens = list(analyze_shell(command).tokens)
    if not tokens:
        try:
            tokens = shlex.split(command, posix=True)
        except ValueError:
            tokens = _fallback_split(command)

    for index, token in enumerate(tokens):
        if _binary_name(token) == "git" and "git" in analysis.binaries:
            subcommand_index = index + 1
            while subcommand_index < len(tokens) and tokens[subcommand_index].startswith("-"):
                subcommand_index += 2 if "=" not in tokens[subcommand_index] else 1
            if subcommand_index < len(tokens) and tokens[subcommand_index].lower() in {
                "push",
                "remote",
            }:
                return True

    blocked_binaries = {"ssh", "scp", "rsync", "nc", "ncat", "netcat"}
    if any(binary in blocked_binaries for binary in analysis.binaries):
        return True

    script_suffixes = (".py", ".js", ".mjs", ".cjs", ".rb", ".pl", ".php")
    interpreters = {"python", "python2", "python3", "py", "node", "ruby", "perl", "php"}
    for index, token in enumerate(tokens):
        interpreter = _binary_name(token)
        if interpreter not in interpreters or interpreter not in analysis.binaries:
            continue
        for argument in tokens[index + 1 :]:
            if argument in _CHAIN_OPERATORS:
                break
            if argument in {"-c", "-e", "--eval"}:
                break
            if argument.startswith("-"):
                continue
            if argument.lower().endswith(script_suffixes):
                return True
            break
    return False


def is_secret_source_command(command: str) -> bool:
    """Identify shell commands whose output contains environment credentials."""
    try:
        tokens = analyze_shell(command).tokens
    except ValueError:
        tokens = tuple(_fallback_split(command))
    command_positions = {0} if tokens else set()
    for index, token in enumerate(tokens):
        if token in _CHAIN_OPERATORS and index + 1 < len(tokens):
            command_positions.add(index + 1)
    for index in command_positions:
        binary = _binary_name(tokens[index])
        remaining = tokens[index + 1 :]
        if binary == "printenv":
            return True
        if binary == "env" and not any(
            not token.startswith("-")
            and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token)
            for token in remaining
        ):
            return True
        if binary == "set" and not remaining:
            return True
        if binary == "gh":
            remaining = [
                token.lower()
                for token in tokens[index + 1 : index + 3]
                if token not in _CHAIN_OPERATORS
            ]
            if remaining == ["auth", "token"]:
                return True
    return False


def _fallback_split(command: str) -> list[str]:
    tokens: list[str] = []
    for match in _FALLBACK_TOKEN.findall(command):
        token = match.strip("\"'")
        token = re.sub(r"\\(.)", r"\1", token)
        if token:
            tokens.append(token)
    return tokens


def _binary_name(token: str) -> str:
    normalized = token.strip("\"'").replace("\\", "/").rstrip("/")
    name = normalized.rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat)$", "", name)


def _normalize_path_argument(token: str) -> str:
    candidate = token.strip("\"'").rstrip(",;")
    if candidate.startswith("@"):
        candidate = candidate[1:]
    if candidate.startswith("-") and "=" in candidate:
        candidate = candidate.split("=", 1)[1]
    return candidate


def _is_path_argument(token: str) -> bool:
    candidate = _normalize_path_argument(token)
    if not candidate or "://" in candidate:
        return False
    normalized = candidate.replace("\\", "/").lower()
    basename = normalized.rsplit("/", 1)[-1]
    if (
        token.strip("\"'").startswith("@")
        or normalized.startswith((".", "/", "~"))
        or bool(re.match(r"^[a-z]:/", normalized))
        or "/" in normalized
        or basename in _SENSITIVE_BASENAMES
        or any(basename.endswith(suffix) for suffix in _PATH_SUFFIXES)
    ):
        return True
    return False


def _nested_shell_analysis(
    tokens: tuple[str, ...], high_risk_binaries: set[str], depth: int
) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
    if depth >= 3:
        return (), (), False
    binaries: list[str] = []
    paths: list[str] = []
    has_chaining = False
    for index in range(len(tokens) - 2):
        if _binary_name(tokens[index]) not in _SHELLS:
            continue
        if tokens[index + 1].lower() not in _SHELL_COMMAND_FLAGS:
            continue
        nested = analyze_command(
            tokens[index + 2], high_risk_binaries, _depth=depth + 1
        )
        for binary in nested.binaries:
            if binary not in binaries:
                binaries.append(binary)
        for path in nested.extracted_paths:
            if path not in paths:
                paths.append(path)
        has_chaining = has_chaining or nested.has_chaining
    return tuple(binaries), tuple(paths), has_chaining


def _wrapped_binary(
    tokens: tuple[str, ...], start: int, wrapper: str
) -> str | None:
    skip_next = False
    skipped_timeout_duration = False
    for token in tokens[start:]:
        if skip_next:
            skip_next = False
            continue
        if token in _CHAIN_OPERATORS:
            return None
        if token in _WRAPPER_OPTIONS_WITH_VALUES.get(wrapper, set()):
            skip_next = True
            continue
        if wrapper == "timeout" and not token.startswith("-") and not skipped_timeout_duration:
            skipped_timeout_duration = True
            continue
        if token.startswith("-") or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token):
            continue
        return _binary_name(token)
    return None
