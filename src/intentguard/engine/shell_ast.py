"""Token-based shell command inspection using shlex."""

from __future__ import annotations

import os
import shlex
from collections.abc import Mapping
from dataclasses import dataclass

_OPERATORS = {"|", "||", "&&", ";", "&"}
_REDIRECTS = {">", ">>", "<", "<<", "2>", "2>>"}
_INTERPRETERS = {
    "python": {"-c", "-m"},
    "python3": {"-c", "-m"},
    "node": {"-e", "--eval"},
    "bash": {"-c"},
    "sh": {"-c"},
    "zsh": {"-c"},
    "powershell": {"-command", "-encodedcommand"},
    "pwsh": {"-command", "-encodedcommand"},
}


@dataclass(frozen=True)
class ShellAnalysis:
    tokens: tuple[str, ...]
    operators: tuple[str, ...]
    has_pipe: bool
    has_subshell: bool
    has_redirect: bool
    interpreter_flags: tuple[str, ...]
    risky_commands: tuple[str, ...]
    parse_error: str | None

    @property
    def has_eval(self) -> bool:
        return any(os.path.basename(token).lower() == "eval" for token in self.tokens)

    @property
    def risky(self) -> bool:
        return bool(
            self.parse_error
            or self.has_pipe
            or self.has_subshell
            or self.has_redirect
            or self.has_eval
            or self.interpreter_flags
            or self.risky_commands
        )


def analyze_shell(
    command: str,
    risky_commands: set[str] | None = None,
    interpreters: Mapping[str, list[str] | set[str]] | None = None,
) -> ShellAnalysis:
    """Lex shell syntax and identify chaining, substitutions, redirects and risky tools."""
    lexer = shlex.shlex(command, posix=True, punctuation_chars="|&;<>()")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = tuple(lexer)
    except ValueError as error:
        return ShellAnalysis((), (), False, False, False, (), (), str(error))

    operators = tuple(token for token in tokens if token in _OPERATORS or token in _REDIRECTS)
    has_pipe = any("|" in token for token in tokens if token in _OPERATORS)
    has_redirect = any(token in _REDIRECTS or token.startswith((">", ">>")) for token in tokens)
    has_subshell = any(
        "$(" in token or "`" in token
        for token in tokens
    ) or any(
        tokens[index] == "$" and index + 1 < len(tokens) and tokens[index + 1].startswith("(")
        for index in range(len(tokens))
    )
    configured_interpreters = {
        name.lower(): {flag.lower() for flag in flags}
        for name, flags in (interpreters or _INTERPRETERS).items()
    }
    interpreter_flags: list[str] = []
    for index, token in enumerate(tokens[:-1]):
        executable = os.path.basename(token).lower()
        if (
            executable in configured_interpreters
            and tokens[index + 1].lower() in configured_interpreters[executable]
        ):
            interpreter_flags.append(f"{executable} {tokens[index + 1]}")

    configured_risks = {name.lower() for name in (risky_commands or set())}
    command_positions = {0} if tokens else set()
    command_positions.update(
        index + 1
        for index, token in enumerate(tokens[:-1])
        if token in _OPERATORS
    )
    found_risks = tuple(
        os.path.basename(token).lower()
        for index, token in enumerate(tokens)
        if index in command_positions and os.path.basename(token).lower() in configured_risks
    )
    return ShellAnalysis(
        tokens=tokens,
        operators=operators,
        has_pipe=has_pipe,
        has_subshell=has_subshell,
        has_redirect=has_redirect,
        interpreter_flags=tuple(interpreter_flags),
        risky_commands=found_risks,
        parse_error=None,
    )
