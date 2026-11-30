"""Token-based shell command inspection using shlex."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass

_OPERATORS = {"|", "|&", "||", "&&", ";", ";;", ";&", ";;&", "&"}
_REDIRECTS = {
    ">",
    ">>",
    "<",
    "<<",
    "<<<",
    "<>",
    "&>",
    "&>>",
    ">|",
    ">&",
    "<&",
    "2>",
    "2>>",
    "2>&1",
}
_REDIRECT_TOKEN_RE = re.compile(r"^(?:\d*[<>]+(?:&\d+|&-)?|&>>?|<>)$")
_PURE_PUNCT_RE = re.compile(r"^[|&;<>]+$")
_INTERPRETERS: dict[str, set[str]] = {
    "python": {"-c", "-m"},
    "python2": {"-c", "-m"},
    "python3": {"-c", "-m"},
    "py": {"-c", "-m"},
    "node": {"-e", "--eval", "-p", "--print"},
    "bun": {"-e", "--eval", "-p", "--print", "run"},
    "deno": {"eval", "run"},
    "npx": {"-y", "--yes"},
    "perl": {"-e", "-E"},
    "ruby": {"-e"},
    "php": {"-r", "-R", "-B", "-E"},
    "lua": {"-e"},
    "rscript": {"-e"},
    "bash": {"-c"},
    "sh": {"-c"},
    "zsh": {"-c"},
    "powershell": {"-c", "-command", "-e", "-en", "-enc", "-encodedcommand"},
    "pwsh": {"-c", "-command", "-e", "-en", "-enc", "-encodedcommand"},
    "cmd": {"/c"},
}

INTERPRETER_OPTIONS_WITH_VALUES: dict[str, set[str]] = {
    "python": {"-W", "-X", "-Q", "--check-hash-based-pycs"},
    "python2": {"-W", "-X", "-Q", "--check-hash-based-pycs"},
    "python3": {"-W", "-X", "-Q", "--check-hash-based-pycs"},
    "py": {"-W", "-X", "-Q", "--check-hash-based-pycs"},
    "node": {
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "--conditions",
        "-C",
        "--env-file",
        "--env-file-if-exists",
    },
    "deno": {
        "--config",
        "-c",
        "--import-map",
        "--lock",
        "--cert",
        "--unsafely-ignore-certificate-errors",
    },
    "bun": {"--config", "-c", "--env-file", "--preload", "-r"},
    "ruby": {
        "-r",
        "-I",
        "-C",
        "-F",
        "-K",
        "-T",
        "-E",
        "--encoding",
        "--external-encoding",
        "--internal-encoding",
    },
    "perl": {"-I", "-M", "-m", "-x", "-F", "-d"},
    "php": {"-d", "-c", "-z", "-f", "--file"},
    "lua": {"-l"},
    "rscript": set(),
    "bash": {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"},
    "sh": {"-o", "+o", "-O", "+O"},
    "zsh": {"-o", "+o", "-O", "+O"},
    "powershell": {
        "-executionpolicy",
        "-ep",
        "-file",
        "-f",
        "-inputformat",
        "-if",
        "-outputformat",
        "-of",
        "-windowstyle",
        "-w",
        "-workingdirectory",
        "-wd",
        "-configurationname",
        "-version",
        "-v",
        "-settingsfile",
        "-custompipename",
    },
    "pwsh": {
        "-executionpolicy",
        "-ep",
        "-file",
        "-f",
        "-inputformat",
        "-if",
        "-outputformat",
        "-of",
        "-windowstyle",
        "-w",
        "-workingdirectory",
        "-wd",
        "-configurationname",
        "-version",
        "-v",
        "-settingsfile",
        "-custompipename",
    },
}

_WRAPPERS_WITH_VALUES: dict[str, set[str]] = {
    "sudo": {
        "-u",
        "--user",
        "-g",
        "--group",
        "-h",
        "--host",
        "-p",
        "--prompt",
        "-C",
        "-r",
        "-t",
        "-U",
        "-D",
        "--chdir",
        "-R",
        "-T",
    },
    "doas": {"-u", "--user", "-a"},
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string", "-a", "--argv0"},
    "exec": {"-a"},
    "ionice": {"-c", "-n", "-p", "-t", "-u"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "-o", "-e", "--input", "--output", "--error"},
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
_COMMAND_WRAPPERS = set(_WRAPPERS_WITH_VALUES) | {"command", "nohup", "builtin", "exec"}
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
_VAR_REF_RE = re.compile(
    r"\$(?:\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!$-])"
)


_ANSI_SIMPLE_ESCAPES = {
    "\\": "\\",
    "'": "'",
    '"': '"',
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
}


def _decode_ansi_c_content(inner: str) -> str:
    out: list[str] = []
    index = 0
    length = len(inner)
    while index < length:
        ch = inner[index]
        if ch != "\\" or index + 1 >= length:
            out.append(ch)
            index += 1
            continue
        nxt = inner[index + 1]
        if nxt in _ANSI_SIMPLE_ESCAPES:
            out.append(_ANSI_SIMPLE_ESCAPES[nxt])
            index += 2
            continue
        if nxt == "x":
            hex_match = re.match(r"[0-9A-Fa-f]{1,2}", inner[index + 2 :])
            if hex_match:
                out.append(chr(int(hex_match.group(0), 16)))
                index += 2 + len(hex_match.group(0))
                continue
        if nxt in {"u", "U"}:
            max_len = 4 if nxt == "u" else 8
            uni_match = re.match(rf"[0-9A-Fa-f]{{1,{max_len}}}", inner[index + 2 :])
            if uni_match:
                code = int(uni_match.group(0), 16)
                out.append(chr(code) if code <= 0x10FFFF else "")
                index += 2 + len(uni_match.group(0))
                continue
        if nxt in "01234567":
            oct_match = re.match(r"[0-7]{1,3}", inner[index + 1 :])
            if oct_match:
                out.append(chr(int(oct_match.group(0), 8) & 0xFF))
                index += 1 + len(oct_match.group(0))
                continue
        if nxt == "c" and index + 2 < length:
            out.append(chr(ord(inner[index + 2].upper()) ^ 64))
            index += 3
            continue
        out.append("\\" + nxt)
        index += 2
    return "".join(out)


def preprocess_shell_command(command: str) -> tuple[str, bool]:
    """Normalize unquoted newlines to ';' and decode unquoted $'...' ANSI-C quotes."""
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    has_ansi_c = False
    index = 0
    length = len(command)
    while index < length:
        ch = command[index]
        if escaped:
            escaped = False
            if ch == "\r" and index + 1 < length and command[index + 1] == "\n":
                index += 2
                out.append(" ")
                continue
            out.append(" " if ch in {"\n", "\r"} else ch)
            index += 1
            continue
        if ch == "\\" and not in_single:
            escaped = True
            out.append(ch)
            index += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            index += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            index += 1
            continue
        if (
            not in_single
            and not in_double
            and ch == "$"
            and index + 1 < length
            and command[index + 1] == '"'
        ):
            has_ansi_c = True
            in_double = True
            out.append('"')
            index += 2
            continue
        if (
            not in_single
            and not in_double
            and ch == "$"
            and index + 1 < length
            and command[index + 1] == "'"
        ):
            cursor = index + 2
            closed = False
            while cursor < length:
                c = command[cursor]
                if c == "\\":
                    cursor += 2
                    continue
                if c == "'":
                    closed = True
                    break
                cursor += 1
            if closed:
                has_ansi_c = True
                decoded = _decode_ansi_c_content(command[index + 2 : cursor])
                out.append("'" + decoded.replace("'", "'\"'\"'") + "'")
                index = cursor + 1
                continue
        if ch in {"\n", "\r"} and not in_single and not in_double:
            if ch == "\r" and index + 1 < length and command[index + 1] == "\n":
                index += 2
            else:
                index += 1
            out.append(" ; ")
            continue
        out.append(ch)
        index += 1
    return "".join(out), has_ansi_c


def normalize_shell_newlines(command: str) -> str:
    """Convert unquoted shell newlines to ';' stage separators, honoring quotes and escapes."""
    normalized, _ = preprocess_shell_command(command)
    return normalized


def is_redirect_token(token: str) -> bool:
    """Return True if token is a shell redirection operator."""
    return (
        token in _REDIRECTS
        or bool(_REDIRECT_TOKEN_RE.fullmatch(token))
        or (
            token.startswith((">", ">>", "&>", "<>", "<<<"))
            and not token.startswith(">(")
        )
    )


def is_env_assignment(token: str) -> bool:
    """Return True when a shell token is a leading VAR=value assignment."""
    return bool(_ASSIGNMENT_RE.fullmatch(token))


def is_variable_command_token(token: str) -> bool:
    """Return True when a command-position token expands a variable or command."""
    return bool(_VAR_REF_RE.search(token)) or "$(" in token or "`" in token


def _executable_name(token: str) -> str:
    normalized = token.strip("\"'").replace("\\", "/").rstrip("/")
    name = normalized.rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat)$", "", name)


def _split_stages(tokens: tuple[str, ...]) -> list[tuple[int, int]]:
    """Return inclusive-exclusive token index ranges for each operator-separated stage."""
    stages: list[tuple[int, int]] = []
    start = 0
    for index, token in enumerate(tokens):
        if token in _OPERATORS:
            if index > start:
                stages.append((start, index))
            start = index + 1
    if start < len(tokens):
        stages.append((start, len(tokens)))
    return stages


def extract_env_split_payload(
    tokens: tuple[str, ...], env_index: int
) -> str | None:
    """Extract payload from `env -S`, `env -iS`, or `env --split-string`."""
    cursor = env_index + 1
    while cursor < len(tokens) and tokens[cursor] not in _OPERATORS:
        arg = tokens[cursor]
        if arg in {"-S", "--split-string"} and cursor + 1 < len(tokens):
            return tokens[cursor + 1]
        if arg.startswith("--split-string="):
            return arg.split("=", 1)[1]
        if arg.startswith("-") and not arg.startswith("--") and "S" in arg[1:]:
            s_pos = arg.find("S", 1)
            if s_pos == len(arg) - 1 and cursor + 1 < len(tokens):
                return tokens[cursor + 1]
            if s_pos < len(arg) - 1:
                return arg[s_pos + 1 :]
        if arg in _WRAPPERS_WITH_VALUES["env"] and cursor + 1 < len(tokens):
            cursor += 2
            continue
        if not arg.startswith("-") and not is_env_assignment(arg):
            break
        cursor += 1
    return None


def _unwrap_stage_command(
    tokens: tuple[str, ...], start: int, end: int
) -> tuple[int | None, list[int]]:
    """Advance past assignments, subshell/brace openers, and wrappers to find command indices."""
    index = start
    while index < end and (is_env_assignment(tokens[index]) or tokens[index] in {"{", "("}):
        index += 1
    if index >= end or tokens[index] in {"}", ")"}:
        return None, []
    cmd_indices = [index]
    current = _executable_name(tokens[index])
    cursor = index + 1
    while current in _COMMAND_WRAPPERS and cursor < end:
        skip_next = False
        skipped_timeout_duration = False
        found_next: int | None = None
        value_opts = _WRAPPERS_WITH_VALUES.get(current, set())
        while cursor < end:
            tok = tokens[cursor]
            if skip_next:
                skip_next = False
                cursor += 1
                continue
            if is_redirect_token(tok):
                cursor += 2 if cursor + 1 < end else 1
                continue
            if tok in value_opts or (
                current == "env"
                and (
                    tok.startswith("--split-string=")
                    or (tok.startswith("-") and not tok.startswith("--") and "S" in tok[1:])
                )
            ):
                if tok in value_opts or (
                    current == "env"
                    and tok.startswith("-")
                    and not tok.startswith("--")
                    and tok.endswith("S")
                ):
                    skip_next = True
                cursor += 1
                continue
            if current == "timeout" and not tok.startswith("-") and not skipped_timeout_duration:
                skipped_timeout_duration = True
                cursor += 1
                continue
            if tok.startswith("-") or is_env_assignment(tok):
                cursor += 1
                continue
            found_next = cursor
            break
        if found_next is None:
            break
        cmd_indices.append(found_next)
        current = _executable_name(tokens[found_next])
        cursor = found_next + 1
    return index, cmd_indices


def _detect_interpreter_flags(
    tokens: tuple[str, ...],
    cmd_index: int,
    stage_end: int,
    configured_interpreters: Mapping[str, set[str]],
) -> list[str]:
    """Scan interpreter options after value-taking flags and bundled short options."""
    executable = _executable_name(tokens[cmd_index])
    raw_flags = configured_interpreters.get(executable)
    if not raw_flags:
        return []
    inline_flags = {flag.lower() for flag in raw_flags}
    value_flags = INTERPRETER_OPTIONS_WITH_VALUES.get(executable, set())
    found: list[str] = []
    skip_next = False
    for token in tokens[cmd_index + 1 : stage_end]:
        if skip_next:
            skip_next = False
            continue
        if token == "--":
            break
        if is_redirect_token(token):
            skip_next = True
            continue
        lower_token = token.lower()
        if "=" in token and token.startswith("-"):
            flag_part = token.split("=", 1)[0]
            flag_lower = flag_part.lower()
            if flag_lower in inline_flags:
                matched = flag_part if flag_part in raw_flags else flag_lower
                found.append(f"{executable} {matched}")
            continue
        if lower_token in inline_flags:
            matched = token if token in raw_flags else lower_token
            found.append(f"{executable} {matched}")
            if not token.startswith(("-", "+", "/")):
                # Subcommand-style markers such as `deno eval` or `deno run`.
                break
            continue
        if token in value_flags or lower_token in value_flags:
            skip_next = True
            continue
        if (
            executable not in {"powershell", "pwsh", "cmd"}
            and token.startswith("-")
            and not token.startswith("--")
            and len(token) > 2
        ):
            # Handle bundled short options (e.g. `perl -we '...'`, `python3 -uc '...'`).
            for pos, ch in enumerate(token[1:], start=1):
                short_flag = f"-{ch}"
                short_lower = short_flag.lower()
                if short_lower in inline_flags:
                    matched = short_flag if short_flag in raw_flags else short_lower
                    found.append(f"{executable} {matched}")
                if short_flag in value_flags or short_lower in value_flags:
                    if pos == len(token) - 1:
                        skip_next = True
                    # Remainder of this token (e.g. `-MFile::Path`, `-Wignore`) is its value.
                    break
            continue
        if token.startswith(("-", "+")):
            continue
        if executable in {"powershell", "pwsh", "cmd"} and token.startswith("/"):
            continue
        # First positional argument reached (script path, module, etc.).
        break
    return found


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
    has_backtick: bool = False
    has_process_substitution: bool = False
    has_variable_command: bool = False
    has_eval_command: bool = False

    @property
    def has_eval(self) -> bool:
        return self.has_eval_command

    @property
    def risky(self) -> bool:
        return bool(
            self.parse_error
            or self.has_pipe
            or self.has_subshell
            or self.has_redirect
            or self.has_eval
            or self.has_backtick
            or self.has_process_substitution
            or self.has_variable_command
            or self.interpreter_flags
            or self.risky_commands
        )


def split_paren_operators(tokens: tuple[str, ...]) -> tuple[str, ...]:
    """Split merged punctuation tokens like ';(' or '((' into operators and parens."""
    result: list[str] = []
    for token in tokens:
        if token in {"<(", ">("} or not re.fullmatch(r"[|&;<>()]+", token):
            result.append(token)
            continue
        cursor = 0
        length = len(token)
        while cursor < length:
            if token[cursor : cursor + 2] in {"<(", ">("}:
                result.append(token[cursor : cursor + 2])
                cursor += 2
            elif token[cursor] in {"(", ")"}:
                result.append(token[cursor])
                cursor += 1
            else:
                start = cursor
                while (
                    cursor < length
                    and token[cursor] not in {"(", ")"}
                    and token[cursor : cursor + 2] not in {"<(", ">("}
                ):
                    cursor += 1
                result.append(token[start:cursor])
    return tuple(result)


def analyze_shell(
    command: str,
    risky_commands: set[str] | None = None,
    interpreters: Mapping[str, list[str] | set[str]] | None = None,
    _depth: int = 0,
) -> ShellAnalysis:
    """Lex shell syntax and identify chaining, substitutions, redirects and risky tools."""
    normalized, has_ansi_c = preprocess_shell_command(command)
    lexer = shlex.shlex(normalized, posix=True, punctuation_chars="|&;<>()")
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        tokens = split_paren_operators(tuple(lexer))
    except ValueError as error:
        return ShellAnalysis((), (), False, False, False, (), (), str(error))

    for token in tokens:
        if _PURE_PUNCT_RE.fullmatch(token) and token not in _OPERATORS and not is_redirect_token(token):
            return ShellAnalysis(
                tokens,
                (),
                False,
                False,
                False,
                (),
                (),
                f"Unsupported shell operator sequence: {token}",
            )

    operators = tuple(
        token for token in tokens if token in _OPERATORS or is_redirect_token(token)
    )
    has_pipe = any("|" in token for token in tokens if token in _OPERATORS)
    has_redirect = any(is_redirect_token(token) for token in tokens)
    has_backtick = any("`" in token for token in tokens)
    has_process_substitution = any(
        "<(" in token or ">(" in token
        for token in tokens
    ) or any(
        tokens[index] in {"<", ">"}
        and index + 1 < len(tokens)
        and tokens[index + 1].startswith("(")
        for index in range(len(tokens))
    )
    has_dollar_subshell = any("$(" in token for token in tokens) or any(
        tokens[index].endswith("$") and index + 1 < len(tokens) and tokens[index + 1].startswith("(")
        for index in range(len(tokens))
    )

    configured_interpreters = {
        name.lower(): set(flags)
        for name, flags in (interpreters or _INTERPRETERS).items()
    }
    configured_risks = {name.lower() for name in (risky_commands or set())}

    interpreter_flags: list[str] = []
    found_risks: list[str] = []
    has_variable_command = has_ansi_c
    has_eval_command = False
    has_group_subshell = False

    for start, end in _split_stages(tokens):
        if start < end and tokens[start] in {"{", "("}:
            has_group_subshell = True
        primary_idx, cmd_indices = _unwrap_stage_command(tokens, start, end)
        if primary_idx is None:
            continue
        if tokens[primary_idx] in {"(", "{"}:
            has_group_subshell = True
        for cmd_idx in cmd_indices:
            tok = tokens[cmd_idx]
            if is_variable_command_token(tok) or (
                tok.endswith("$") and cmd_idx + 1 < end and tokens[cmd_idx + 1].startswith("(")
            ):
                has_variable_command = True
            exe = _executable_name(tok)
            if exe == "eval":
                has_eval_command = True
            if exe in configured_risks:
                found_risks.append(exe)
            for flag_match in _detect_interpreter_flags(
                tokens, cmd_idx, end, configured_interpreters
            ):
                if flag_match not in interpreter_flags:
                    interpreter_flags.append(flag_match)

    # Also detect `eval` inside a subshell or process substitution (`$(eval ...)` / `(FOO=1 eval ...)`).
    for index, token in enumerate(tokens):
        if token in {"(", "<(", ">("}:
            cursor = index + 1
            while cursor < len(tokens) and is_env_assignment(tokens[cursor]):
                cursor += 1
            if cursor < len(tokens) and _executable_name(tokens[cursor]) == "eval":
                has_eval_command = True

    # Inspect `env -S` / `-iS` / `--split-string` payloads recursively (fail-closed at depth limit).
    for index, token in enumerate(tokens):
        if _executable_name(token) != "env":
            continue
        split_payload = extract_env_split_payload(tokens, index)
        if not split_payload:
            continue
        if _depth >= 3:
            return ShellAnalysis(
                tokens,
                operators,
                has_pipe,
                True,
                has_redirect,
                tuple(interpreter_flags),
                tuple(found_risks),
                "Nested shell recursion depth exceeded.",
            )
        nested = analyze_shell(
            split_payload,
            risky_commands=risky_commands,
            interpreters=interpreters,
            _depth=_depth + 1,
        )
        if nested.parse_error:
            return ShellAnalysis(
                tokens,
                operators,
                has_pipe,
                True,
                has_redirect,
                tuple(interpreter_flags),
                tuple(found_risks),
                nested.parse_error,
            )
        has_pipe = has_pipe or nested.has_pipe
        has_redirect = has_redirect or nested.has_redirect
        has_backtick = has_backtick or nested.has_backtick
        has_process_substitution = (
            has_process_substitution or nested.has_process_substitution
        )
        has_variable_command = (
            has_variable_command or nested.has_variable_command
        )
        has_eval_command = has_eval_command or nested.has_eval_command
        has_dollar_subshell = has_dollar_subshell or nested.has_subshell
        for flag_match in nested.interpreter_flags:
            if flag_match not in interpreter_flags:
                interpreter_flags.append(flag_match)
        for risk_cmd in nested.risky_commands:
            if risk_cmd not in found_risks:
                found_risks.append(risk_cmd)

    has_subshell = has_dollar_subshell or has_backtick or has_group_subshell

    return ShellAnalysis(
        tokens=tokens,
        operators=operators,
        has_pipe=has_pipe,
        has_subshell=has_subshell,
        has_redirect=has_redirect,
        interpreter_flags=tuple(interpreter_flags),
        risky_commands=tuple(found_risks),
        parse_error=None,
        has_backtick=has_backtick,
        has_process_substitution=has_process_substitution,
        has_variable_command=has_variable_command,
        has_eval_command=has_eval_command,
    )
