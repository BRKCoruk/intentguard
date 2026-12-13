"""Semantic inspection of shell-like command strings."""

from __future__ import annotations

import re
import shlex
from collections.abc import Sequence
from dataclasses import dataclass

from intentguard.engine.shell_ast import (
    _SHELL_CLOSING_KEYWORDS,
    INTERPRETER_OPTIONS_WITH_VALUES,
    advance_stage_prefix,
    analyze_shell,
    expand_command_tokens,
    extract_env_split_payload,
    find_wrapped_binary_index,
    is_env_assignment,
    is_redirect_token,
    is_variable_command_token,
    normalize_shell_newlines,
)
from intentguard.engine.shell_ast import (
    expand_braces as expand_braces,
)
from intentguard.engine.shell_ast import (
    extract_flat_brace_branches as extract_flat_brace_branches,
)

_CHAIN_OPERATORS = {"|", "|&", "||", "&&", ";", ";;", ";&", ";;&", "&"}
_REDIRECT_TOKENS = {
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
    "hexdump",
    "less",
    "more",
    "move-item",
    "mv",
    "nl",
    "od",
    "open",
    "readlink",
    "remove-item",
    "rm",
    "set-content",
    "sort",
    "sqlite3",
    "stat",
    "strings",
    "tac",
    "tail",
    "tee",
    "touch",
    "type",
    "xxd",
}
_POSIX_SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
_SHELLS = _POSIX_SHELLS | {"cmd", "powershell", "pwsh"}
_SHELL_OPTIONS_WITH_VALUES: dict[str, set[str]] = {
    "bash": {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"},
    "sh": {"-o", "+o", "-O", "+O"},
    "zsh": {"-o", "+o", "-O", "+O"},
    "dash": {"-o", "+o"},
    "ksh": {"-o", "+o"},
    "powershell": {
        "-executionpolicy",
        "-ep",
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
    "cmd": set(),
}
_POWERSHELL_FILE_FLAGS = {"-file", "-f"}
_SHELL_COMMAND_FLAGS = {
    "-c",
    "/c",
    "-command",
    "--command",
    "-e",
    "-en",
    "-enc",
    "-encodedcommand",
}
_SCRIPT_INTERPRETERS = {
    "python",
    "python2",
    "python3",
    "py",
    "node",
    "ruby",
    "perl",
    "php",
    "lua",
    "rscript",
    "deno",
    "bun",
}
_INTERPRETER_INLINE_FLAGS: dict[str, set[str]] = {
    "python": {"-c", "-m"},
    "python2": {"-c", "-m"},
    "python3": {"-c", "-m"},
    "py": {"-c", "-m"},
    "node": {"-e", "--eval", "-p", "--print"},
    "bun": {"-e", "--eval", "-p", "--print", "run"},
    "deno": {"eval", "run"},
    "ruby": {"-e"},
    "perl": {"-e", "-E"},
    "php": {"-r", "-R", "-B", "-E"},
    "lua": {"-e"},
    "rscript": {"-e"},
}
_INTERPRETER_FILE_VALUE_FLAGS = {
    "-r",
    "--require",
    "--import",
    "--loader",
    "--experimental-loader",
    "--env-file",
    "--env-file-if-exists",
    "-f",
    "--file",
}
_SCRIPT_SUFFIXES = (
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".rb",
    ".pl",
    ".php",
    ".lua",
    ".r",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
)
_COMMAND_WRAPPERS = {
    "builtin",
    "command",
    "coproc",
    "doas",
    "env",
    "exec",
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
_GIT_SAFE_VALUE_OPTIONS = {
    "-C",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--list-cmds",
}
_GIT_BLOCKED_SUBCOMMANDS = {
    "push",
    "remote",
    "fetch",
    "pull",
    "clone",
    "submodule",
    "ls-remote",
    "send-email",
}
_FIND_DANGEROUS_OPTIONS = {
    "-exec",
    "-execdir",
    "-ok",
    "-okdir",
    "-delete",
    "-fls",
    "-fprint",
    "-fprint0",
    "-fprintf",
    "-l",
    "-h",
    "-follow",
}
_FIND_EXEC_OPTIONS = {"-exec", "-execdir", "-ok", "-okdir"}
_AWK_BINARIES = {"awk", "gawk", "mawk", "nawk"}
_AWK_SYSTEM_RE = re.compile(r"\bsystem\s*\(", re.IGNORECASE)
_EMBEDDED_PROTECTED_QUOTED_RE = re.compile(
    r"""(["'])([^"']*(?:\.intentguard|policies|dashboard\.token|audit\.sqlite3)[^"']*)\1""",
    re.IGNORECASE,
)
_EMBEDDED_PROTECTED_PATH_RE = re.compile(
    r"""(?:[A-Za-z]:[/\\]|~[/\\]|/)?(?:[A-Za-z0-9_.*?-]+[/\\])*(?:\.intentguard|policies)(?:[/\\][A-Za-z0-9_.*?-]+)*|(?:[A-Za-z]:[/\\]|~[/\\]|/)?(?:[A-Za-z0-9_.*?-]+[/\\])*(?:dashboard\.token|audit\.sqlite3[A-Za-z0-9_.*?-]*)""",
    re.IGNORECASE,
)
_WINDOWS_DRIVE_QUOTED_RE = re.compile(
    r"""(["'])([A-Za-z]:\\[^"']+)\1"""
)
_WINDOWS_DRIVE_PATH_RE = re.compile(
    r"""(?<![A-Za-z0-9_])([A-Za-z]:\\[^\s"'|&;<>()]+)"""
)
_BRACE_RANGE_RE = re.compile(
    r"^(?:(-?\d+)\.\.(-?\d+)|([A-Za-z])\.\.([A-Za-z]))$"
)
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
    "policies",
    ".intentguard",
}
_DANGEROUS_ENV_VARS = {
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EXEC_PATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_TEMPLATE_DIR",
    "PAGER",
    "LESSOPEN",
    "LESSCLOSE",
    "MANPAGER",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PATH",
    "IFS",
    "CDPATH",
    "GLOBIGNORE",
    "SHELLOPTS",
    "BASHOPTS",
    "ZDOTDIR",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "PHPRC",
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
}
_DANGEROUS_ENV_PREFIXES = (
    "GIT_",
    "LD_",
    "DYLD_",
    "BASH_",
    "PYTHON",
    "NODE_",
    "PERL",
    "RUBY",
)
_DANGEROUS_ENV_SUFFIXES = ("_PRELOAD", "_PAGER", "_OPTIONS")
_CODE_EXEC_ENV_VARS = {
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "IFS",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "RUBYOPT",
    "RUBYLIB",
    "SHELLOPTS",
    "BASHOPTS",
    "PHPRC",
}
_FALLBACK_TOKEN = re.compile(r"""(?:'[^']*'|"[^"]*"|\\.|[^\s])+""")


@dataclass(frozen=True)
class ShellStage:
    tokens: tuple[str, ...]
    binary: str | None
    raw_command: str | None
    is_path_qualified: bool
    args: tuple[str, ...]
    has_assignment_only: bool = False
    env_assignments: tuple[str, ...] = ()


@dataclass(frozen=True)
class AllowlistResult:
    allowed: bool
    hard_deny: bool
    reason: str


@dataclass(frozen=True)
class ShellCommandAnalysis:
    binary: str | None
    binaries: tuple[str, ...]
    high_risk_binaries: tuple[str, ...]
    extracted_paths: tuple[str, ...]
    has_chaining: bool
    parse_error: str | None
    high_risk_constructs: tuple[str, ...] = ()
    has_variable_command: bool = False
    has_eval: bool = False
    has_backtick: bool = False
    has_process_substitution: bool = False
    has_subshell: bool = False
    dynamic_paths: tuple[str, ...] = ()
    executed_paths: tuple[str, ...] = ()
    stages: tuple[ShellStage, ...] = ()
    dangerous_env_overrides: tuple[str, ...] = ()


def _is_code_exec_env_var(name: str) -> bool:
    upper = name.upper()
    return (
        upper in _CODE_EXEC_ENV_VARS
        or upper.startswith(("LD_", "DYLD_"))
        or upper.endswith("_PRELOAD")
    )


def analyze_command(
    command: str,
    high_risk_binaries: set[str] | None = None,
    _depth: int = 0,
) -> ShellCommandAnalysis:
    """Split a command safely and extract executables, paths, constructs, and stages."""
    normalized_cmd = normalize_shell_newlines(command)
    try:
        split_tokens = shlex.split(normalized_cmd, posix=True)
        parse_error = None
    except ValueError as error:
        split_tokens = _fallback_split(normalized_cmd)
        parse_error = str(error)

    syntax = analyze_shell(command)
    tokens = syntax.tokens if syntax.parse_error is None else tuple(split_tokens)
    if not tokens:
        tokens = tuple(split_tokens)

    binaries: list[str] = []
    paths: list[str] = []
    dynamic_paths: list[str] = []
    executed_paths: list[str] = []
    high_risk_constructs: list[str] = []
    dangerous_env_overrides: list[str] = []
    stages: list[ShellStage] = []

    def _add_unique(target: list[str], item: str) -> None:
        if item and item not in target:
            target.append(item)

    stage_ranges: list[tuple[int, int]] = []
    stage_start = 0
    has_chaining = (
        syntax.has_pipe
        or syntax.has_subshell
        or syntax.has_redirect
        or syntax.has_process_substitution
    )
    for index, token in enumerate(tokens):
        if token in _CHAIN_OPERATORS:
            has_chaining = True
            if index > stage_start:
                stage_ranges.append((stage_start, index))
            stage_start = index + 1
    if stage_start < len(tokens):
        stage_ranges.append((stage_start, len(tokens)))

    command_positions: set[int] = set()
    stage_bounds: dict[int, int] = {}
    in_case = False

    for start, end in stage_ranges:
        if start < end and tokens[start] == "case":
            in_case = True
        cmd_idx = advance_stage_prefix(tokens, start, end, in_case=in_case)
        stage_has_esac = any(tok == "esac" for tok in tokens[start:end])
        if stage_has_esac:
            in_case = False
        if start < end and tokens[start] == "case" and cmd_idx >= end:
            continue
        stage_assignments = [
            tokens[idx]
            for idx in range(start, min(cmd_idx, end))
            if is_env_assignment(tokens[idx])
        ]
        if (
            cmd_idx >= end
            or tokens[cmd_idx] in {"}", ")"}
            or tokens[cmd_idx] in _SHELL_CLOSING_KEYWORDS
        ):
            if tokens[start:end] in {("}",), (")",)} or (
                end - start == 1 and tokens[start] in _SHELL_CLOSING_KEYWORDS
            ):
                continue
            for assignment in stage_assignments:
                env_name = assignment.split("=", 1)[0].upper()
                if _is_code_exec_env_var(env_name):
                    _add_unique(dangerous_env_overrides, env_name)
            stages.append(
                ShellStage(
                    tokens=tokens[start:end],
                    binary=None,
                    raw_command=None,
                    is_path_qualified=False,
                    args=(),
                    has_assignment_only=True,
                    env_assignments=tuple(stage_assignments),
                )
            )
            continue

        raw_cmd = tokens[cmd_idx]
        expanded_raw_cmds, _ = expand_command_tokens(raw_cmd)
        expanded_binaries = [
            name for cand in expanded_raw_cmds if (name := _binary_name(cand))
        ]
        binary = expanded_binaries[0] if expanded_binaries else ""
        is_path_qualified = any(
            _is_path_qualified_command(cand) for cand in expanded_raw_cmds
        )
        command_positions.add(cmd_idx)
        stage_bounds[cmd_idx] = end
        for cand_bin in expanded_binaries:
            _add_unique(binaries, cand_bin)
        if binary in {"export", "declare", "typeset", "local", "readonly"}:
            stage_assignments.extend(
                arg for arg in tokens[cmd_idx + 1 : end] if is_env_assignment(arg)
            )
        if any(cand_bin in _COMMAND_WRAPPERS for cand_bin in expanded_binaries):
            wrapped_start = cmd_idx + 1
            wrapped_by_list = [
                cand_bin for cand_bin in expanded_binaries if cand_bin in _COMMAND_WRAPPERS
            ]
            wrapped_by = wrapped_by_list[0]
            while wrapped_by in _COMMAND_WRAPPERS and wrapped_start < end:
                wrapped_index = _wrapped_binary_index(
                    tokens, wrapped_start, end, wrapped_by
                )
                if wrapped_index is None:
                    if wrapped_by == "env":
                        stage_assignments.extend(
                            tok for tok in tokens[wrapped_start:end] if is_env_assignment(tok)
                        )
                    break
                if wrapped_by == "env":
                    stage_assignments.extend(
                        tok
                        for tok in tokens[wrapped_start:wrapped_index]
                        if is_env_assignment(tok)
                    )
                wrapped_tok = tokens[wrapped_index]
                wrapped_cands, _ = expand_command_tokens(wrapped_tok)
                wrapped_bins = [
                    name for cand in wrapped_cands if (name := _binary_name(cand))
                ]
                for wbin in wrapped_bins:
                    _add_unique(binaries, wbin)
                command_positions.add(wrapped_index)
                stage_bounds[wrapped_index] = end
                next_wrapper = next(
                    (wbin for wbin in wrapped_bins if wbin in _COMMAND_WRAPPERS),
                    "",
                )
                wrapped_by = next_wrapper
                wrapped_start = wrapped_index + 1

        for assignment in stage_assignments:
            env_name = assignment.split("=", 1)[0].upper()
            if _is_code_exec_env_var(env_name):
                _add_unique(dangerous_env_overrides, env_name)

        stages.append(
            ShellStage(
                tokens=tokens[start:end],
                binary=binary or None,
                raw_command=raw_cmd,
                is_path_qualified=is_path_qualified,
                args=tokens[cmd_idx + 1 : end],
                has_assignment_only=False,
                env_assignments=tuple(stage_assignments),
            )
        )

    # Detect high-risk constructs and extract find -exec targets.
    for cmd_idx in sorted(command_positions):
        cmd_bins = [
            name
            for cand in expand_command_tokens(tokens[cmd_idx])[0]
            if (name := _binary_name(cand))
        ]
        end = stage_bounds.get(cmd_idx, len(tokens))
        stage_args = tokens[cmd_idx + 1 : end]
        if "xargs" in cmd_bins:
            _add_unique(high_risk_constructs, "xargs")
        if "rg" in cmd_bins and not _check_rg_allowlist(stage_args, allow_symlink_flags=True).allowed:
            _add_unique(high_risk_constructs, "rg --pre")
        if "sort" in cmd_bins and not _check_sort_allowlist(stage_args).allowed:
            _add_unique(high_risk_constructs, "sort --compress")
        if any(b in _AWK_BINARIES for b in cmd_bins) and any(
            _AWK_SYSTEM_RE.search(arg) for arg in stage_args
        ):
            _add_unique(high_risk_constructs, "awk system()")
        if "find" in cmd_bins:
            for arg_offset, arg in enumerate(stage_args):
                if arg.lower() in _FIND_EXEC_OPTIONS:
                    _add_unique(high_risk_constructs, "find -exec")
                    if arg_offset + 1 < len(stage_args):
                        exec_raw = stage_args[arg_offset + 1]
                        for exec_cand in expand_command_tokens(exec_raw)[0]:
                            exec_target = _binary_name(exec_cand)
                            if exec_target:
                                _add_unique(binaries, exec_target)
                        if _is_path_qualified_command(exec_raw):
                            norm = _normalize_path_argument(exec_raw)
                            _add_unique(executed_paths, norm)
                            _add_unique(paths, norm)

    # Extract paths and dynamic path expressions.
    path_command_positions = {
        index
        for index in command_positions
        if any(
            _binary_name(cand) in _PATH_COMMANDS
            for cand in expand_command_tokens(tokens[index])[0]
        )
    }
    active_command = -1
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if index in command_positions:
            active_command = index
            if _is_path_qualified_command(token) and not is_variable_command_token(token):
                norm = _normalize_path_argument(token)
                _add_unique(executed_paths, norm)
                _add_unique(paths, norm)
            elif _is_path_argument(token):
                norm = _normalize_path_argument(token)
                _add_unique(paths, norm)
            index += 1
            continue
        if token in _CHAIN_OPERATORS or is_redirect_token(token) or token in {"(", ")", "<(", ">(", "{", "}"}:
            index += 1
            continue
        if token == "$" and index + 1 < len(tokens) and tokens[index + 1].startswith("("):  # noqa: S105  # shell $() syntax token
            is_path_ctx = active_command in path_command_positions
            if is_path_ctx:
                expr, _ = _collect_paren_expr(tokens, index)
                _add_unique(dynamic_paths, expr)
            index += 1
            continue
        if token.endswith("$") and index + 1 < len(tokens) and tokens[index + 1].startswith("("):
            expr, _ = _collect_paren_expr(tokens, index)
            _add_unique(dynamic_paths, expr)
            index += 1
            continue
        active_binary = _binary_name(tokens[active_command]) if active_command >= 0 else ""
        if active_binary == "git":
            if token in {"-C", "--git-dir", "--work-tree", "--exec-path"} and index + 1 < len(tokens):
                next_path = _normalize_path_argument(tokens[index + 1])
                _add_unique(paths, next_path)
                index += 2
                continue
            if token.startswith("-C") and len(token) > 2:
                _add_unique(paths, _normalize_path_argument(token[2:]))
                index += 1
                continue
        if active_binary == "dd" and token.startswith(("if=", "of=")):
            dd_path = _normalize_path_argument(token.split("=", 1)[1])
            if dd_path:
                _add_unique(paths, dd_path)
            index += 1
            continue
        if _is_path_argument(token) or (
            active_command in path_command_positions
            and not token.startswith("-")
            and "://" not in token
        ):
            norm = _normalize_path_argument(token)
            if "$(" in norm or "`" in norm:
                _add_unique(dynamic_paths, norm)
            else:
                _add_unique(paths, norm)
        elif (
            active_command in path_command_positions
            and ("$(" in token or "`" in token)
        ):
            _add_unique(dynamic_paths, token)
        index += 1

    # Extract target file arguments for grep/rg without flagging the search pattern.
    for cmd_idx in sorted(command_positions):
        cmd_bins = [
            name
            for cand in expand_command_tokens(tokens[cmd_idx])[0]
            if (name := _binary_name(cand))
        ]
        end = stage_bounds.get(cmd_idx, len(tokens))
        if any(b in {"grep", "egrep", "fgrep", "rg"} for b in cmd_bins):
            for gpath in _extract_grep_paths(tokens, cmd_idx, end):
                _add_unique(paths, gpath)
        if any(b in _SCRIPT_INTERPRETERS or b in _SHELLS for b in cmd_bins):
            for arg in tokens[cmd_idx + 1 : end]:
                for _, quoted_match in _EMBEDDED_PROTECTED_QUOTED_RE.findall(arg):
                    _add_unique(paths, quoted_match)
                for match in _EMBEDDED_PROTECTED_PATH_RE.findall(arg):
                    _add_unique(paths, match)
    for _, quoted_win_path in _WINDOWS_DRIVE_QUOTED_RE.findall(command):
        _add_unique(paths, _normalize_path_argument(quoted_win_path))
    for win_path in _WINDOWS_DRIVE_PATH_RE.findall(command):
        _add_unique(paths, _normalize_path_argument(win_path))

    # Extract script/executable paths passed to interpreters and shells.
    for cmd_idx in sorted(command_positions):
        end = stage_bounds.get(cmd_idx, len(tokens))
        for script_path in _extract_executed_scripts(tokens, cmd_idx, end):
            _add_unique(executed_paths, script_path)
            _add_unique(paths, script_path)

    nested = _nested_shell_analysis(
        tokens, high_risk_binaries or set(), depth=_depth
    )
    for binary in nested.binaries:
        _add_unique(binaries, binary)
    for path in nested.extracted_paths:
        _add_unique(paths, path)
    for construct in nested.high_risk_constructs:
        _add_unique(high_risk_constructs, construct)
    for dpath in nested.dynamic_paths:
        _add_unique(dynamic_paths, dpath)
    for epath in nested.executed_paths:
        _add_unique(executed_paths, epath)
    for env_var in nested.dangerous_env_overrides:
        _add_unique(dangerous_env_overrides, env_var)

    has_chaining = has_chaining or nested.has_chaining or parse_error is not None or nested.parse_error is not None
    has_variable_command = syntax.has_variable_command or nested.has_variable_command
    has_eval = syntax.has_eval or nested.has_eval
    has_backtick = syntax.has_backtick or nested.has_backtick
    has_process_substitution = (
        syntax.has_process_substitution or nested.has_process_substitution
    )
    has_subshell = syntax.has_subshell or nested.has_subshell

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
        parse_error=parse_error or syntax.parse_error or nested.parse_error,
        high_risk_constructs=tuple(high_risk_constructs),
        has_variable_command=has_variable_command,
        has_eval=has_eval,
        has_backtick=has_backtick,
        has_process_substitution=has_process_substitution,
        has_subshell=has_subshell,
        dynamic_paths=tuple(dynamic_paths),
        executed_paths=tuple(executed_paths),
        stages=tuple(stages),
        dangerous_env_overrides=tuple(dangerous_env_overrides),
    )


def evaluate_secret_taint_allowlist(
    command: str,
    analysis: ShellCommandAnalysis,
    allowed_commands: Sequence[str],
) -> AllowlistResult:
    """Evaluate every command stage against the SECRET_TAINT allowlist."""
    if analysis.parse_error:
        return AllowlistResult(False, True, "Unparseable shell command is denied under SECRET_TAINT.")
    if analysis.has_subshell or analysis.has_backtick:
        return AllowlistResult(False, True, "Subshells and backticks are denied under SECRET_TAINT.")
    if analysis.has_eval:
        return AllowlistResult(False, True, "eval is denied under SECRET_TAINT.")
    if analysis.has_process_substitution:
        return AllowlistResult(False, True, "Process substitution is denied under SECRET_TAINT.")
    if analysis.has_variable_command:
        return AllowlistResult(False, True, "Variable command invocation is denied under SECRET_TAINT.")
    if not analysis.stages:
        return AllowlistResult(False, True, "Empty shell command is denied under SECRET_TAINT.")

    allowed_simple: set[str] = set()
    allowed_git_subcommands: set[str] = set()
    for entry in allowed_commands:
        parts = entry.strip().lower().split()
        if not parts:
            continue
        if len(parts) == 1:
            if parts[0] == "git":
                allowed_git_subcommands.update({"status", "diff", "log", "show"})
            else:
                allowed_simple.add(parts[0])
        elif parts[0] == "git":
            allowed_git_subcommands.add(parts[1])

    for stage in analysis.stages:
        for assignment in stage.env_assignments:
            env_name = assignment.split("=", 1)[0].upper()
            if _is_dangerous_env_var(env_name):
                return AllowlistResult(
                    False,
                    True,
                    f"Dangerous environment override '{env_name}' is blocked under SECRET_TAINT.",
                )
        if stage.has_assignment_only or not stage.binary:
            return AllowlistResult(
                False,
                False,
                "Command stage without an allowlisted executable is not permitted under SECRET_TAINT.",
            )
        if stage.is_path_qualified:
            return AllowlistResult(
                False,
                False,
                f"Path-qualified executable '{stage.raw_command}' is not allowlisted under SECRET_TAINT.",
            )
        if stage.binary == "xargs":
            return AllowlistResult(
                False,
                True,
                "Command 'xargs' is blocked under SECRET_TAINT.",
            )
        if stage.binary == "git":
            git_result = _check_git_allowlist(stage.args, allowed_git_subcommands)
            if not git_result.allowed:
                return git_result
            continue
        if stage.binary == "find":
            if "find" not in allowed_simple:
                return AllowlistResult(
                    False,
                    False,
                    "Command 'find' is not allowlisted under SECRET_TAINT.",
                )
            find_result = _check_find_allowlist(stage.args)
            if not find_result.allowed:
                return find_result
            continue
        if stage.binary == "rg":
            if "rg" not in allowed_simple:
                return AllowlistResult(
                    False,
                    False,
                    "Command 'rg' is not allowlisted under SECRET_TAINT.",
                )
            rg_result = _check_rg_allowlist(stage.args)
            if not rg_result.allowed:
                return rg_result
            continue
        if stage.binary in {"grep", "egrep", "fgrep"}:
            if stage.binary not in allowed_simple:
                return AllowlistResult(
                    False,
                    False,
                    f"Command '{stage.binary}' is not allowlisted under SECRET_TAINT.",
                )
            grep_result = _check_grep_allowlist(stage.args)
            if not grep_result.allowed:
                return grep_result
            continue
        if stage.binary == "sort":
            if "sort" not in allowed_simple:
                return AllowlistResult(
                    False,
                    False,
                    "Command 'sort' is not allowlisted under SECRET_TAINT.",
                )
            sort_result = _check_sort_allowlist(stage.args)
            if not sort_result.allowed:
                return sort_result
            continue
        if stage.binary == "uniq":
            if "uniq" not in allowed_simple:
                return AllowlistResult(
                    False,
                    False,
                    "Command 'uniq' is not allowlisted under SECRET_TAINT.",
                )
            uniq_result = _check_uniq_allowlist(stage.args)
            if not uniq_result.allowed:
                return uniq_result
            continue
        if stage.binary not in allowed_simple:
            return AllowlistResult(
                False,
                False,
                f"Command '{stage.binary}' is not allowlisted under SECRET_TAINT.",
            )

    # Also ensure wrapped binaries (when a wrapper itself was allowlisted) are vetted.
    for binary in analysis.binaries:
        if binary == "git":
            if not any(stage.binary == "git" for stage in analysis.stages):
                return AllowlistResult(
                    False,
                    False,
                    "Wrapped 'git' command is not allowlisted under SECRET_TAINT.",
                )
            continue
        if binary not in allowed_simple:
            return AllowlistResult(
                False,
                False,
                f"Wrapped command '{binary}' is not allowlisted under SECRET_TAINT.",
            )

    if analysis.high_risk_constructs:
        return AllowlistResult(
            False,
            True,
            f"High-risk construct '{analysis.high_risk_constructs[0]}' is blocked under SECRET_TAINT.",
        )

    return AllowlistResult(
        True,
        False,
        "All shell stages are allowlisted under SECRET_TAINT.",
    )


def _is_dangerous_env_var(name: str) -> bool:
    upper = name.upper()
    return (
        upper in _DANGEROUS_ENV_VARS
        or upper.startswith(_DANGEROUS_ENV_PREFIXES)
        or upper.endswith(_DANGEROUS_ENV_SUFFIXES)
    )


def _check_git_allowlist(
    args: tuple[str, ...], allowed_git_subcommands: set[str]
) -> AllowlistResult:
    subcommand: str | None = None
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            break
        if arg == "-c" or (arg.startswith("-c") and len(arg) > 2):
            return AllowlistResult(
                False,
                True,
                "git -c configuration override is blocked under SECRET_TAINT.",
            )
        if (
            arg in {"--config-env", "--exec-path", "--ext-diff", "--output"}
            or arg.startswith(("--config-env=", "--exec-path=", "--output="))
        ):
            return AllowlistResult(
                False,
                True,
                f"git option '{arg}' is blocked under SECRET_TAINT.",
            )
        if arg in _GIT_SAFE_VALUE_OPTIONS:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        if subcommand is None:
            subcommand = arg.lower()

    if subcommand is None:
        return AllowlistResult(
            False,
            False,
            "git invocation without a subcommand is not allowlisted under SECRET_TAINT.",
        )
    if subcommand in _GIT_BLOCKED_SUBCOMMANDS:
        return AllowlistResult(
            False,
            True,
            f"git subcommand '{subcommand}' is blocked under SECRET_TAINT.",
        )
    if subcommand not in allowed_git_subcommands:
        return AllowlistResult(
            False,
            False,
            f"git subcommand '{subcommand}' is not allowlisted under SECRET_TAINT.",
        )
    return AllowlistResult(True, False, f"git {subcommand} is allowlisted.")


def _check_rg_allowlist(
    args: tuple[str, ...], *, allow_symlink_flags: bool = False
) -> AllowlistResult:
    for arg in args:
        if arg == "--":
            break
        if arg in {"--pre", "--hostname-bin"} or arg.startswith(
            ("--pre=", "--hostname-bin=")
        ):
            return AllowlistResult(
                False,
                True,
                f"rg option '{arg}' is blocked under SECRET_TAINT.",
            )
        if not allow_symlink_flags and (
            arg in {"-L", "--follow"}
            or (arg.startswith("-") and not arg.startswith("--") and "L" in arg[1:])
        ):
            return AllowlistResult(
                False,
                True,
                f"rg symlink-following option '{arg}' is blocked under SECRET_TAINT.",
            )
    return AllowlistResult(True, False, "rg invocation is allowlisted.")


def _check_grep_allowlist(args: tuple[str, ...]) -> AllowlistResult:
    for arg in args:
        if arg == "--":
            break
        if arg in {"-R", "--dereference-recursive"} or (
            arg.startswith("-") and not arg.startswith("--") and "R" in arg[1:]
        ):
            return AllowlistResult(
                False,
                True,
                f"grep symlink-following option '{arg}' is blocked under SECRET_TAINT.",
            )
    return AllowlistResult(True, False, "grep invocation is allowlisted.")


def _check_sort_allowlist(args: tuple[str, ...]) -> AllowlistResult:
    for arg in args:
        if arg == "--":
            break
        if arg == "-o" or arg.startswith(("--compress", "--out")):
            return AllowlistResult(
                False,
                True,
                f"sort option '{arg}' is blocked under SECRET_TAINT.",
            )
        if arg.startswith("-") and not arg.startswith("--") and "o" in arg[1:]:
            return AllowlistResult(
                False,
                True,
                f"sort option '{arg}' is blocked under SECRET_TAINT.",
            )
    return AllowlistResult(True, False, "sort invocation is allowlisted.")


def _check_uniq_allowlist(args: tuple[str, ...]) -> AllowlistResult:
    value_flags = {
        "-f",
        "--skip-fields",
        "-s",
        "--skip-chars",
        "-w",
        "--check-chars",
    }
    positional_count = 0
    skip_next = False
    after_double_dash = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if not after_double_dash and arg == "--":
            after_double_dash = True
            continue
        if not after_double_dash and arg.startswith("-") and arg != "-":
            if arg in value_flags:
                skip_next = True
                continue
            # Also handle short combined forms like -f1, -s4, -w8 safely as options.
            continue
        positional_count += 1
        if positional_count >= 2:
            return AllowlistResult(
                False,
                True,
                "uniq output file argument is blocked under SECRET_TAINT.",
            )
    return AllowlistResult(True, False, "uniq invocation is allowlisted.")


def _check_find_allowlist(args: tuple[str, ...]) -> AllowlistResult:
    for arg in args:
        lower = arg.lower()
        if lower in _FIND_DANGEROUS_OPTIONS or lower.startswith(
            ("-exec=", "-execdir=", "-ok=", "-okdir=", "-fprint")
        ):
            return AllowlistResult(
                False,
                True,
                f"find option '{arg}' is blocked under SECRET_TAINT.",
            )
    return AllowlistResult(True, False, "find invocation is allowlisted.")


def is_secret_taint_risky(command: str, analysis: ShellCommandAnalysis) -> bool:
    """Detect sensitive command families that must not run in a secret-tainted scope."""
    if analysis.high_risk_constructs:
        return True

    blocked_binaries = {"ssh", "scp", "rsync", "nc", "ncat", "netcat", "xargs"}
    if any(binary in blocked_binaries for binary in analysis.binaries):
        return True

    for stage in analysis.stages:
        if stage.is_path_qualified:
            return True
        if stage.binary == "git":
            git_check = _check_git_allowlist(
                stage.args, {"status", "diff", "log", "show", "branch", "tag", "rev-parse"}
            )
            if git_check.hard_deny:
                return True
        if stage.binary == "find" and not _check_find_allowlist(stage.args).allowed:
            return True
        if stage.binary == "uniq" and _check_uniq_allowlist(stage.args).hard_deny:
            return True

    tokens = list(analyze_shell(command).tokens)
    if not tokens:
        try:
            tokens = shlex.split(command, posix=True)
        except ValueError:
            tokens = _fallback_split(command)

    for index, token in enumerate(tokens):
        executable = _binary_name(token)
        if (
            executable in _SHELLS
            and executable in analysis.binaries
            and _extract_shell_script_arg(tokens, index) is not None
        ):
            return True
        if executable not in _SCRIPT_INTERPRETERS or executable not in analysis.binaries:
            continue
        inline_flags = _INTERPRETER_INLINE_FLAGS.get(executable, set())
        value_flags = INTERPRETER_OPTIONS_WITH_VALUES.get(executable, set())
        skip_next = False
        for argument in tokens[index + 1 :]:
            if skip_next:
                skip_next = False
                continue
            if argument in _CHAIN_OPERATORS:
                break
            if argument == "--":
                continue
            lower_arg = argument.lower()
            if lower_arg in inline_flags or (
                "=" in argument and lower_arg.split("=", 1)[0] in inline_flags
            ):
                return True
            if argument in value_flags or lower_arg in value_flags:
                skip_next = True
                continue
            if argument.startswith("-") and not argument.startswith("--") and len(argument) > 2:
                if any(f"-{ch}".lower() in inline_flags for ch in argument[1:]):
                    return True
                continue
            if argument.startswith("-"):
                continue
            if lower_arg.endswith(_SCRIPT_SUFFIXES) or "/" in argument or "\\" in argument:
                return True
            break
    return False


def is_secret_source_command(command: str) -> bool:
    """Identify shell commands whose output contains environment credentials."""
    try:
        tokens = analyze_shell(command).tokens
    except ValueError:
        tokens = tuple(_fallback_split(command))
    stages: list[tuple[int, int]] = []
    start = 0
    for index, token in enumerate(tokens):
        if token in _CHAIN_OPERATORS:
            if index > start:
                stages.append((start, index))
            start = index + 1
    if start < len(tokens):
        stages.append((start, len(tokens)))

    for stage_start, stage_end in stages:
        index = advance_stage_prefix(tokens, stage_start, stage_end)
        while index < stage_end and _binary_name(tokens[index]) in _COMMAND_WRAPPERS:
            wrapper = _binary_name(tokens[index])
            if wrapper == "env":
                remaining_after_env = tokens[index + 1 : stage_end]
                if not any(
                    not tok.startswith("-") and not is_env_assignment(tok)
                    for tok in remaining_after_env
                ):
                    return True
            next_idx = _wrapped_binary_index(tokens, index + 1, stage_end, wrapper)
            if next_idx is None:
                break
            index = next_idx
        if index >= stage_end:
            continue
        binary = _binary_name(tokens[index])
        remaining = tokens[index + 1 : stage_end]
        if binary == "printenv":
            return True
        if binary == "env" and not any(
            not token.startswith("-") and not is_env_assignment(token)
            for token in remaining
        ):
            return True
        if binary == "set" and not remaining:
            return True
        if binary == "gh":
            sub = [
                token.lower()
                for token in remaining[:2]
                if token not in _CHAIN_OPERATORS
            ]
            if sub == ["auth", "token"]:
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
    if not normalized and token.strip("\"'") == "/":
        return ""
    name = normalized.rsplit("/", 1)[-1].lower()
    return re.sub(r"\.(?:exe|cmd|bat)$", "", name)


def _is_path_qualified_command(token: str) -> bool:
    normalized = token.strip("\"'").replace("\\", "/")
    return "/" in normalized or bool(re.match(r"^[A-Za-z]:", normalized))


def _normalize_path_argument(token: str) -> str:
    candidate = token.strip("\"'").rstrip(",;")
    if candidate.startswith("@"):
        candidate = candidate[1:]
    if candidate.startswith("-") and "=" in candidate:
        candidate = candidate.split("=", 1)[1]
    elif (
        len(candidate) > 2
        and candidate[0] == "-"
        and candidate[1].isalpha()
        and not candidate.startswith("--")
    ):
        tail = candidate[2:]
        if _is_single_path_argument(tail):
            candidate = tail
    return candidate


def _extract_grep_paths(
    tokens: tuple[str, ...], cmd_idx: int, stage_end: int
) -> list[str]:
    """Extract target file arguments from grep/rg while skipping the pattern argument."""
    paths: list[str] = []
    has_explicit_pattern = False
    seen_pattern_positional = False
    value_flags = {
        "-e",
        "--regexp",
        "-f",
        "--file",
        "-m",
        "--max-count",
        "-A",
        "-B",
        "-C",
        "-g",
        "--glob",
        "-t",
        "--type",
        "-T",
        "--type-not",
        "--pre",
        "--pre-glob",
        "-M",
        "--max-columns",
        "-d",
        "--directories",
        "-D",
        "--devices",
        "--exclude",
        "--include",
        "--exclude-from",
    }
    skip_next_mode: str | None = None
    after_double_dash = False
    for arg in tokens[cmd_idx + 1 : stage_end]:
        if skip_next_mode is not None:
            if skip_next_mode == "file":
                paths.append(_normalize_path_argument(arg))
            skip_next_mode = None
            continue
        if arg in _CHAIN_OPERATORS or is_redirect_token(arg) or arg in {")", "}"}:
            break
        if not after_double_dash and arg == "--":
            after_double_dash = True
            continue
        if not after_double_dash and arg.startswith("-"):
            if arg in {"-e", "--regexp"} or arg.startswith(("-e", "--regexp=")):
                has_explicit_pattern = True
                if arg in {"-e", "--regexp"}:
                    skip_next_mode = "pattern"
                continue
            if arg in {"-f", "--file"}:
                has_explicit_pattern = True
                skip_next_mode = "file"
                continue
            if arg.startswith("--file="):
                has_explicit_pattern = True
                paths.append(_normalize_path_argument(arg.split("=", 1)[1]))
                continue
            if arg in value_flags:
                skip_next_mode = "skip"
                continue
            if arg.startswith("-f") and len(arg) > 2:
                has_explicit_pattern = True
                paths.append(_normalize_path_argument(arg[2:]))
                continue
            continue
        if not has_explicit_pattern and not seen_pattern_positional:
            seen_pattern_positional = True
            continue
        if "://" not in arg:
            paths.append(_normalize_path_argument(arg))
    return paths


def _is_path_argument(token: str) -> bool:
    candidate = _normalize_path_argument(token)
    if not candidate or "://" in candidate:
        return False
    if "{" in candidate and "}" in candidate:
        variants, _ = expand_braces(candidate, max_expansions=32)
        if any(_is_single_path_argument(variant) for variant in variants):
            return True
    return _is_single_path_argument(candidate, raw_token=token)


def _is_single_path_argument(candidate: str, raw_token: str = "") -> bool:
    normalized = candidate.replace("\\", "/").lower()
    basename = normalized.rsplit("/", 1)[-1]
    return (
        raw_token.strip("\"'").startswith("@")
        or normalized.startswith((".", "/", "~", "$"))
        or bool(re.match(r"^[a-z]:/", normalized))
        or "/" in normalized
        or basename in _SENSITIVE_BASENAMES
        or any(basename.endswith(suffix) for suffix in _PATH_SUFFIXES)
    )


def _collect_paren_expr(tokens: tuple[str, ...], start_idx: int) -> tuple[str, int]:
    parts = [tokens[start_idx]]
    depth = 0
    cursor = start_idx + 1
    while cursor < len(tokens):
        tok = tokens[cursor]
        parts.append(tok)
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
            if depth <= 0:
                break
        cursor += 1
    return " ".join(parts), cursor


def _extract_executed_scripts(
    tokens: tuple[str, ...], cmd_idx: int, stage_end: int
) -> list[str]:
    executable = _binary_name(tokens[cmd_idx])
    results: list[str] = []
    if executable in {"source", "."}:
        for arg in tokens[cmd_idx + 1 : stage_end]:
            if arg in _REDIRECT_TOKENS:
                break
            if not arg.startswith("-"):
                results.append(_normalize_path_argument(arg))
                break
        return results

    if executable in _SHELLS:
        script = _extract_shell_script_arg(tokens[:stage_end], cmd_idx)
        if script is not None:
            results.append(_normalize_path_argument(script))
        return results

    if executable not in _SCRIPT_INTERPRETERS:
        return results

    inline_flags = _INTERPRETER_INLINE_FLAGS.get(executable, set())
    value_flags = INTERPRETER_OPTIONS_WITH_VALUES.get(executable, set())
    skip_next_reason: str | None = None
    for arg in tokens[cmd_idx + 1 : stage_end]:
        if skip_next_reason is not None:
            if skip_next_reason == "file_value":
                results.append(_normalize_path_argument(arg))
            skip_next_reason = None
            continue
        if arg in _REDIRECT_TOKENS:
            break
        if arg == "--":
            continue
        lower = arg.lower()
        if "=" in arg and arg.startswith("-"):
            flag_part = lower.split("=", 1)[0]
            if flag_part in inline_flags:
                return results
            if flag_part in _INTERPRETER_FILE_VALUE_FLAGS:
                results.append(_normalize_path_argument(arg.split("=", 1)[1]))
            continue
        if lower in inline_flags:
            return results
        if arg in value_flags or lower in value_flags:
            skip_next_reason = (
                "file_value" if lower in _INTERPRETER_FILE_VALUE_FLAGS else "skip"
            )
            continue
        if arg.startswith("-") and not arg.startswith("--") and len(arg) > 2:
            for pos, ch in enumerate(arg[1:], start=1):
                short_flag = f"-{ch}"
                short_lower = short_flag.lower()
                if short_lower in inline_flags:
                    return results
                if short_flag in value_flags or short_lower in value_flags:
                    if pos == len(arg) - 1:
                        skip_next_reason = (
                            "file_value"
                            if short_lower in _INTERPRETER_FILE_VALUE_FLAGS
                            else "skip"
                        )
                    break
            continue
        if arg.startswith("-"):
            continue
        if arg != "-":
            results.append(_normalize_path_argument(arg))
        break
    return results


def _extract_shell_script_arg(tokens: Sequence[str], cmd_idx: int) -> str | None:
    executable = _binary_name(tokens[cmd_idx])
    shell_value_opts = _SHELL_OPTIONS_WITH_VALUES.get(executable, set())
    skip_next = False
    for arg in tokens[cmd_idx + 1 :]:
        if skip_next:
            skip_next = False
            continue
        if arg in _CHAIN_OPERATORS or arg in _REDIRECT_TOKENS:
            break
        if arg == "--":
            continue
        lower = arg.lower()
        if lower in _SHELL_COMMAND_FLAGS:
            return None
        if executable in {"powershell", "pwsh"} and lower in _POWERSHELL_FILE_FLAGS:
            continue
        if lower in shell_value_opts:
            skip_next = True
            continue
        if (
            executable in _POSIX_SHELLS
            and arg.startswith("-")
            and not arg.startswith("--")
            and "c" in arg[1:].lower()
        ):
            return None
        if arg.startswith(("-", "+")):
            continue
        return arg
    return None


def _nested_shell_analysis(
    tokens: tuple[str, ...], high_risk_binaries: set[str], depth: int
) -> ShellCommandAnalysis:
    binaries: list[str] = []
    paths: list[str] = []
    constructs: list[str] = []
    dynamic_paths: list[str] = []
    executed_paths: list[str] = []
    dangerous_env_overrides: list[str] = []
    has_chaining = False
    has_variable_command = False
    has_eval = False
    has_backtick = False
    has_process_substitution = False
    has_subshell = False

    for index, token in enumerate(tokens):
        nested_cmd: str | None = None
        expanded_exes = [
            name
            for cand in expand_command_tokens(token)[0]
            if (name := _binary_name(cand))
        ]
        if "env" in expanded_exes:
            nested_cmd = extract_env_split_payload(tokens, index)
        elif any(exe in _SHELLS for exe in expanded_exes):
            exe = next(exe for exe in expanded_exes if exe in _SHELLS)
            shell_value_opts = _SHELL_OPTIONS_WITH_VALUES.get(exe, set())
            skip_next = False
            cursor = index + 1
            while cursor < len(tokens):
                arg = tokens[cursor]
                if skip_next:
                    skip_next = False
                    cursor += 1
                    continue
                if arg in _CHAIN_OPERATORS:
                    break
                lower = arg.lower()
                if lower in _SHELL_COMMAND_FLAGS:
                    if cursor + 1 < len(tokens) and tokens[cursor + 1] not in _CHAIN_OPERATORS:
                        nested_cmd = tokens[cursor + 1]
                    break
                if (
                    exe in _POSIX_SHELLS
                    and arg.startswith("-")
                    and not arg.startswith("--")
                    and "c" in arg[1:].lower()
                ):
                    c_pos = arg.lower().find("c", 1)
                    tail = arg[c_pos + 1 :]
                    if not tail or (
                        re.fullmatch(r"[A-Za-z]+", tail)
                        and cursor + 1 < len(tokens)
                        and tokens[cursor + 1] not in _CHAIN_OPERATORS
                    ):
                        if cursor + 1 < len(tokens) and tokens[cursor + 1] not in _CHAIN_OPERATORS:
                            nested_cmd = tokens[cursor + 1]
                    else:
                        nested_cmd = tail
                    break
                if lower in shell_value_opts or (
                    exe in {"powershell", "pwsh"} and lower in _POWERSHELL_FILE_FLAGS
                ):
                    skip_next = True
                    cursor += 1
                    continue
                if arg.startswith(("-", "+")):
                    cursor += 1
                    continue
                break
        if nested_cmd is None:
            continue
        if depth >= 3:
            return ShellCommandAnalysis(
                binary=None,
                binaries=tuple(binaries),
                high_risk_binaries=(),
                extracted_paths=tuple(paths),
                has_chaining=True,
                parse_error="Nested shell recursion depth exceeded.",
            )
        nested = analyze_command(nested_cmd, high_risk_binaries, _depth=depth + 1)
        if nested.parse_error:
            return ShellCommandAnalysis(
                binary=None,
                binaries=tuple(binaries),
                high_risk_binaries=(),
                extracted_paths=tuple(paths),
                has_chaining=True,
                parse_error=nested.parse_error,
            )
        for binary in nested.binaries:
            if binary not in binaries:
                binaries.append(binary)
        for path in nested.extracted_paths:
            if path not in paths:
                paths.append(path)
        for construct in nested.high_risk_constructs:
            if construct not in constructs:
                constructs.append(construct)
        for dpath in nested.dynamic_paths:
            if dpath not in dynamic_paths:
                dynamic_paths.append(dpath)
        for epath in nested.executed_paths:
            if epath not in executed_paths:
                executed_paths.append(epath)
        for env_var in nested.dangerous_env_overrides:
            if env_var not in dangerous_env_overrides:
                dangerous_env_overrides.append(env_var)
        has_chaining = has_chaining or nested.has_chaining
        has_variable_command = has_variable_command or nested.has_variable_command
        has_eval = has_eval or nested.has_eval
        has_backtick = has_backtick or nested.has_backtick
        has_process_substitution = (
            has_process_substitution or nested.has_process_substitution
        )
        has_subshell = has_subshell or nested.has_subshell

    return ShellCommandAnalysis(
        binary=None,
        binaries=tuple(binaries),
        high_risk_binaries=(),
        extracted_paths=tuple(paths),
        has_chaining=has_chaining,
        parse_error=None,
        high_risk_constructs=tuple(constructs),
        has_variable_command=has_variable_command,
        has_eval=has_eval,
        has_backtick=has_backtick,
        has_process_substitution=has_process_substitution,
        has_subshell=has_subshell,
        dynamic_paths=tuple(dynamic_paths),
        executed_paths=tuple(executed_paths),
        dangerous_env_overrides=tuple(dangerous_env_overrides),
    )


def _wrapped_binary_index(
    tokens: tuple[str, ...], start: int, end: int, wrapper: str
) -> int | None:
    return find_wrapped_binary_index(
        tokens, start, end, wrapper, stop_on_operators=_CHAIN_OPERATORS
    )
