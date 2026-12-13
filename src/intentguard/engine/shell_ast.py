"""Token-based shell command inspection using shlex."""

from __future__ import annotations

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
_COMMAND_WRAPPERS = set(_WRAPPERS_WITH_VALUES) | {
    "command",
    "nohup",
    "builtin",
    "exec",
    "coproc",
}
_SHELL_PREFIX_KEYWORDS = {"!", "if", "then", "elif", "else", "while", "until", "do"}
_SHELL_CLOSING_KEYWORDS = {"fi", "done", "esac"}
_BRACE_RANGE_RE = re.compile(
    r"^(?:(-?\d+)\.\.(-?\d+)|([A-Za-z])\.\.([A-Za-z]))$"
)
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*")
_VAR_REF_RE = re.compile(
    r"\$(?:\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!$-])"
)


def expand_braces(pattern: str, max_expansions: int = 200) -> tuple[list[str], bool]:
    """Explicitly expand shell {a,b} and {1..N} brace expressions up to max_expansions."""
    if max_expansions < 1:
        return [pattern], True
    if "{" not in pattern or "}" not in pattern:
        return [pattern], False

    queue: list[str] = [pattern]
    expanded: list[str] = []
    truncated = False

    while queue:
        current = queue.pop(0)
        match = _find_expandable_brace(current, max_expansions)
        if match is None:
            expanded.append(current)
            if len(expanded) >= max_expansions:
                if queue:
                    truncated = True
                break
            continue
        start, end, alternatives, item_truncated = match
        if item_truncated:
            truncated = True
        prefix = current[:start]
        suffix = current[end + 1 :]
        for alt in alternatives:
            candidate = f"{prefix}{alt}{suffix}"
            queue.insert(0, candidate)
            if len(expanded) + len(queue) > max_expansions * 2:
                truncated = True
                break
        if truncated and len(expanded) + len(queue) >= max_expansions:
            while queue and len(expanded) < max_expansions:
                expanded.append(queue.pop(0))
            break

    if len(expanded) > max_expansions:
        expanded = expanded[:max_expansions]
        truncated = True
    return expanded or [pattern], truncated


def extract_flat_brace_branches(pattern: str) -> list[str]:
    """Extract non-combinatorial branch paths when brace expansion is truncated."""
    if "{" not in pattern or "}" not in pattern:
        return [pattern]
    results: list[str] = []
    index = 0
    length = len(pattern)
    while index < length:
        if pattern[index] == "\\":
            index += 2
            continue
        if pattern[index] != "{":
            index += 1
            continue
        depth = 1
        cursor = index + 1
        comma_positions: list[int] = []
        while cursor < length and depth > 0:
            c = pattern[cursor]
            if c == "\\":
                cursor += 2
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            elif c == "," and depth == 1:
                comma_positions.append(cursor)
            cursor += 1
        if depth == 0 and comma_positions:
            prefix = pattern[:index]
            suffix = pattern[cursor + 1 :]
            prev = index + 1
            for comma in [*comma_positions, cursor]:
                alt = pattern[prev:comma]
                candidate = f"{prefix}{alt}{suffix}"
                if "{" in alt and "}" in alt:
                    results.extend(extract_flat_brace_branches(candidate))
                elif candidate not in results:
                    results.append(candidate)
                prev = comma + 1
            break
        index += 1
    return results or [pattern]


def _find_expandable_brace(
    text: str, max_expansions: int
) -> tuple[int, int, list[str], bool] | None:
    index = 0
    length = len(text)
    while index < length:
        ch = text[index]
        if ch == "\\":
            index += 2
            continue
        if ch != "{":
            index += 1
            continue
        depth = 1
        cursor = index + 1
        comma_positions: list[int] = []
        while cursor < length and depth > 0:
            c = text[cursor]
            if c == "\\":
                cursor += 2
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            elif c == "," and depth == 1:
                comma_positions.append(cursor)
            cursor += 1
        if depth != 0:
            index += 1
            continue
        if comma_positions:
            parts: list[str] = []
            prev = index + 1
            for comma in comma_positions:
                parts.append(text[prev:comma])
                prev = comma + 1
            parts.append(text[prev:cursor])
            return index, cursor, list(reversed(parts)), False
        inner = text[index + 1 : cursor]
        range_items = _expand_brace_range(inner, max_expansions)
        if range_items is not None:
            items, range_truncated = range_items
            return index, cursor, list(reversed(items)), range_truncated
        index = cursor + 1
    return None


def _expand_brace_range(
    inner: str, max_expansions: int
) -> tuple[list[str], bool] | None:
    match = _BRACE_RANGE_RE.fullmatch(inner)
    if match is None:
        return None
    if match.group(1) is not None and match.group(2) is not None:
        raw_start, raw_end = match.group(1), match.group(2)
        start_num, end_num = int(raw_start), int(raw_end)
        step = 1 if start_num <= end_num else -1
        width = 0
        if (raw_start.startswith("0") and len(raw_start) > 1) or (
            raw_end.startswith("0") and len(raw_end) > 1
        ):
            width = max(len(raw_start), len(raw_end))
        items: list[str] = []
        truncated = False
        for value in range(start_num, end_num + step, step):
            if len(items) >= max_expansions:
                truncated = True
                break
            if width:
                items.append(f"{value:0{width}d}")
            else:
                items.append(str(value))
        return items, truncated
    start_char, end_char = match.group(3), match.group(4)
    start_ord, end_ord = ord(start_char), ord(end_char)
    step = 1 if start_ord <= end_ord else -1
    items = [chr(code) for code in range(start_ord, end_ord + step, step)]
    if len(items) > max_expansions:
        return items[:max_expansions], True
    return items, False


def expand_command_tokens(token: str) -> tuple[list[str], bool]:
    """Expand brace expressions in a command-position token, filtering empty branches."""
    if "{" not in token or "}" not in token:
        return [token], False
    variants, truncated = expand_braces(token, max_expansions=32)
    if truncated:
        for branch in extract_flat_brace_branches(token):
            if branch not in variants:
                variants.append(branch)
    non_empty = [variant for variant in variants if variant]
    did_expand = variants != [token]
    return (non_empty or [token]), did_expand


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
    """Strip unquoted comments, splice \\<newline>, normalize newlines to ';', and decode $'...'."""
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    at_word_start = True
    has_ansi_c = False
    index = 0
    length = len(command)
    while index < length:
        ch = command[index]
        if escaped:
            escaped = False
            out.append(ch)
            at_word_start = False
            index += 1
            continue
        if ch == "\\" and not in_single:
            if index + 2 < length and command[index + 1] == "\r" and command[index + 2] == "\n":
                index += 3
                continue
            if index + 1 < length and command[index + 1] in {"\n", "\r"}:
                index += 2
                continue
            escaped = True
            out.append(ch)
            at_word_start = False
            index += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            at_word_start = False
            index += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            at_word_start = False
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
            at_word_start = False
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
                at_word_start = False
                index = cursor + 1
                continue
        if not in_single and not in_double and ch == "#" and at_word_start:
            while index < length and command[index] not in {"\n", "\r"}:
                index += 1
            continue
        if ch in {"\n", "\r"} and not in_single and not in_double:
            if ch == "\r" and index + 1 < length and command[index + 1] == "\n":
                index += 2
            else:
                index += 1
            out.append(" ; ")
            at_word_start = True
            continue
        out.append(ch)
        if not in_single and not in_double:
            at_word_start = ch in {" ", "\t", ";", "|", "&", "(", ")", "<", ">"}
        else:
            at_word_start = False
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


def _wrapper_short_value_chars(wrapper: str) -> set[str]:
    return {
        opt[1:]
        for opt in _WRAPPERS_WITH_VALUES.get(wrapper, set())
        if len(opt) == 2 and opt.startswith("-") and opt[1] != "-"
    }


def extract_env_split_payload(
    tokens: tuple[str, ...], env_index: int
) -> str | None:
    """Extract payload from `env -S`, `env -iS`, or `env --split-string`."""
    short_value_chars = _wrapper_short_value_chars("env") - {"S"}
    cursor = env_index + 1
    while cursor < len(tokens) and tokens[cursor] not in _OPERATORS:
        arg = tokens[cursor]
        if arg == "--":
            break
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
        if (
            short_value_chars
            and arg.startswith("-")
            and not arg.startswith("--")
            and len(arg) > 2
        ):
            takes_next = False
            for pos, ch in enumerate(arg[1:], start=1):
                if ch in short_value_chars:
                    if pos == len(arg) - 1:
                        takes_next = True
                    break
            cursor += 2 if (takes_next and cursor + 1 < len(tokens)) else 1
            continue
        if not arg.startswith("-") and not is_env_assignment(arg):
            break
        cursor += 1
    return None


def find_wrapped_binary_index(
    tokens: tuple[str, ...],
    start: int,
    end: int,
    wrapper: str,
    *,
    stop_on_operators: set[str] | frozenset[str] | None = None,
) -> int | None:
    """Find the wrapped command token index after wrapper flags, bundles, and redirects."""
    cursor = start
    if wrapper == "coproc" and cursor + 1 < end:
        tok = tokens[cursor]
        nxt = tokens[cursor + 1]
        if (
            not tok.startswith("-")
            and not is_env_assignment(tok)
            and tok not in {"{", "("}
            and (
                nxt in {"{", "("}
                or nxt in (_SHELL_PREFIX_KEYWORDS | {"for", "case", "select"})
            )
        ):
            cursor += 1

    skip_next = False
    skipped_timeout_duration = False
    after_double_dash = False
    value_opts = _WRAPPERS_WITH_VALUES.get(wrapper, set())
    short_value_chars = _wrapper_short_value_chars(wrapper)
    while cursor < end:
        tok = tokens[cursor]
        if skip_next:
            skip_next = False
            cursor += 1
            continue
        if stop_on_operators and tok in stop_on_operators:
            return None
        if is_redirect_token(tok):
            cursor += 2 if cursor + 1 < end else 1
            continue
        if tok in {"{", "("} or tok in _SHELL_PREFIX_KEYWORDS:
            cursor += 1
            continue
        if tok in {"}", ")"} or tok in _SHELL_CLOSING_KEYWORDS:
            return None
        if not after_double_dash:
            if tok == "--":
                after_double_dash = True
                cursor += 1
                continue
            if wrapper == "env" and (
                tok.startswith("--split-string=")
                or (tok.startswith("-") and not tok.startswith("--") and "S" in tok[1:])
            ):
                if tok.startswith("-") and not tok.startswith("--") and tok.endswith("S"):
                    skip_next = True
                cursor += 1
                continue
            if tok in value_opts:
                skip_next = True
                cursor += 1
                continue
            if (
                tok.startswith("--")
                and "=" in tok
                and tok.split("=", 1)[0] in value_opts
            ):
                cursor += 1
                continue
            if (
                short_value_chars
                and tok.startswith("-")
                and not tok.startswith("--")
                and len(tok) > 2
            ):
                for pos, ch in enumerate(tok[1:], start=1):
                    if ch in short_value_chars:
                        if pos == len(tok) - 1:
                            skip_next = True
                        break
                cursor += 1
                continue
            if (
                wrapper == "timeout"
                and not tok.startswith("-")
                and not skipped_timeout_duration
            ):
                skipped_timeout_duration = True
                cursor += 1
                continue
            if tok.startswith("-"):
                cursor += 1
                continue
        if is_env_assignment(tok) and (wrapper == "env" or not after_double_dash):
            cursor += 1
            continue
        return cursor
    return None


def advance_stage_prefix(
    tokens: tuple[str, ...], start: int, end: int, *, in_case: bool = False
) -> int:
    """Advance past case headers/patterns, shell keywords, group openers, and assignments."""
    index = start
    if index < end and tokens[index] == "case":
        in_idx = next((i for i in range(index + 1, end) if tokens[i] == "in"), None)
        if in_idx is not None:
            rparen = next((i for i in range(in_idx + 1, end) if tokens[i] == ")"), None)
            if rparen is None:
                return end
            index = rparen + 1
    elif in_case and index < end:
        if tokens[index] != "(":
            rparen = next((i for i in range(index, end) if tokens[i] == ")"), None)
            if rparen is not None:
                index = rparen + 1
        elif index + 1 < end:
            rparen = next((i for i in range(index + 1, end) if tokens[i] == ")"), None)
            if rparen is not None and rparen + 1 < end:
                index = rparen + 1

    while index < end and (
        is_env_assignment(tokens[index])
        or tokens[index] in {"{", "("}
        or tokens[index] in _SHELL_PREFIX_KEYWORDS
    ):
        index += 1
    return index


def _unwrap_stage_command(
    tokens: tuple[str, ...], start: int, end: int, *, in_case: bool = False
) -> tuple[int | None, list[int]]:
    """Advance past assignments, keywords, subshell/brace openers, and wrappers."""
    index = advance_stage_prefix(tokens, start, end, in_case=in_case)
    if index >= end or tokens[index] in {"}", ")"} or tokens[index] in _SHELL_CLOSING_KEYWORDS:
        return None, []
    cmd_indices = [index]
    expanded_current = [
        _executable_name(cand) for cand in expand_command_tokens(tokens[index])[0]
    ]
    cursor = index + 1
    while any(exe in _COMMAND_WRAPPERS for exe in expanded_current) and cursor < end:
        wrapper = next(exe for exe in expanded_current if exe in _COMMAND_WRAPPERS)
        found_next = find_wrapped_binary_index(tokens, cursor, end, wrapper)
        if found_next is None:
            break
        cmd_indices.append(found_next)
        expanded_current = [
            _executable_name(cand)
            for cand in expand_command_tokens(tokens[found_next])[0]
        ]
        cursor = found_next + 1
    return index, cmd_indices


def _detect_interpreter_flags(
    tokens: tuple[str, ...],
    cmd_index: int,
    stage_end: int,
    configured_interpreters: Mapping[str, set[str]],
    *,
    executable_override: str | None = None,
) -> list[str]:
    """Scan interpreter options after value-taking flags and bundled short options."""
    executable = executable_override or _executable_name(tokens[cmd_index])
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
        if token == "--":  # noqa: S105  # POSIX end-of-options shell token, not a credential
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

    in_case = False
    for start, end in _split_stages(tokens):
        if start < end and tokens[start] in {"{", "("}:
            has_group_subshell = True
        if start < end and tokens[start] == "case":
            in_case = True
        primary_idx, cmd_indices = _unwrap_stage_command(
            tokens, start, end, in_case=in_case
        )
        if any(tok == "esac" for tok in tokens[start:end]):
            in_case = False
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
            expanded_cands, _ = expand_command_tokens(tok)
            for cand in expanded_cands:
                exe = _executable_name(cand)
                if not exe:
                    continue
                if exe == "eval":
                    has_eval_command = True
                if exe in configured_risks and exe not in found_risks:
                    found_risks.append(exe)
                for flag_match in _detect_interpreter_flags(
                    tokens,
                    cmd_idx,
                    end,
                    configured_interpreters,
                    executable_override=exe,
                ):
                    if flag_match not in interpreter_flags:
                        interpreter_flags.append(flag_match)

    # Also detect `eval` inside a subshell or process substitution (`$(eval ...)` / `(FOO=1 eval ...)`).
    for index, token in enumerate(tokens):
        if token in {"(", "<(", ">("}:
            cursor = index + 1
            while cursor < len(tokens) and is_env_assignment(tokens[cursor]):
                cursor += 1
            if cursor < len(tokens):
                for cand in expand_command_tokens(tokens[cursor])[0]:
                    if _executable_name(cand) == "eval":
                        has_eval_command = True

    # Inspect `env -S` / `-iS` / `--split-string` payloads recursively (fail-closed at depth limit).
    for index, token in enumerate(tokens):
        if not any(
            _executable_name(cand) == "env"
            for cand in expand_command_tokens(token)[0]
        ):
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
