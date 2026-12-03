"""Helpers for `intentguard policy check` and `intentguard policy explain`."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from intentguard.engine.canonicalizer import extract_paths_from_arguments
from intentguard.engine.policy_engine import (
    Decision,
    PolicyConfig,
    PolicyEngine,
    PolicyRequest,
    host_matches_domain_pattern,
    normalize_domain_pattern,
    resolve_policy_path,
)
from intentguard.engine.state import TaintState
from intentguard.proxy.mcp_helpers import operation_for_tool
from intentguard.storage.audit_db import AuditDB

_OVERLY_BROAD_SENSITIVE_PATTERNS = frozenset(
    {
        "*",
        "**",
        "**/*",
        "*.*",
        "*token*",
        "*key*",
        "*auth*",
        "*pass*",
    }
)


def default_policy_path() -> Path:
    """Return the packaged default_policy.yaml path."""
    return Path(__file__).resolve().parent / "policies" / "default_policy.yaml"


def load_policy_config(
    policy_path: Path | None,
    *,
    profile: str | None = None,
) -> tuple[PolicyConfig, Path]:
    """Load and validate a YAML policy file against PolicyConfig."""
    selected = resolve_policy_path(policy_path, profile)
    with selected.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle)
    if loaded is None:
        loaded = {}
    if not isinstance(loaded, dict):
        raise ValueError(
            f"Policy root must be a YAML mapping, got {type(loaded).__name__}."
        )
    config = PolicyConfig.model_validate(loaded)
    return config, selected.resolve()


def _check_domain_list_warnings(
    domains: list[str], label: str
) -> list[str]:
    warnings: list[str] = []
    seen: set[str] = set()
    normalized_entries: list[str] = []
    for raw in domains:
        norm = normalize_domain_pattern(raw)
        if norm in seen:
            warnings.append(
                f"Duplicate domain pattern {raw!r} in {label}."
            )
            continue
        seen.add(norm)
        normalized_entries.append(norm)
        if norm.startswith("*.") and "." not in norm[2:]:
            warnings.append(
                f"Overly broad single-label wildcard domain {raw!r} in {label}."
            )

    for entry in normalized_entries:
        for other in normalized_entries:
            if entry == other or not other.startswith("*."):
                continue
            if entry.startswith("*."):
                other_suffix = other[2:]
                entry_suffix = entry[2:]
                if entry_suffix.endswith("." + other_suffix):
                    warnings.append(
                        f"Domain pattern {entry!r} in {label} is already covered by {other!r}."
                    )
                    break
            elif host_matches_domain_pattern(entry, other):
                warnings.append(
                    f"Domain pattern {entry!r} in {label} is already covered by {other!r}."
                )
                break
    return warnings


def _domain_pattern_can_intersect(server_pat: str, global_pat: str) -> bool:
    s_norm = normalize_domain_pattern(server_pat)
    g_norm = normalize_domain_pattern(global_pat)
    if not s_norm.startswith("*.") and not g_norm.startswith("*."):
        return s_norm == g_norm
    if not s_norm.startswith("*.") and g_norm.startswith("*."):
        return host_matches_domain_pattern(s_norm, g_norm)
    if s_norm.startswith("*.") and not g_norm.startswith("*."):
        return host_matches_domain_pattern(g_norm, s_norm)
    s_suffix = s_norm[2:]
    g_suffix = g_norm[2:]
    return (
        s_suffix == g_suffix
        or s_suffix.endswith("." + g_suffix)
        or g_suffix.endswith("." + s_suffix)
    )


def collect_policy_warnings(config: PolicyConfig) -> list[str]:
    """Return non-fatal policy hygiene warnings for a validated PolicyConfig."""
    warnings: list[str] = []

    if not config.no_access_paths:
        warnings.append(
            "no_access_paths is empty (runtime IntentGuard paths are still guarded dynamically, "
            "but explicit workspace protections like 'policies/**' are missing)."
        )

    for pattern in config.sensitive_file_patterns:
        normalized = pattern.strip().lower().replace("\\", "/")
        if normalized in _OVERLY_BROAD_SENSITIVE_PATTERNS:
            warnings.append(
                f"Overly broad sensitive_file_patterns entry {pattern!r} may cause false-positive SECRET_TAINT."
            )

    warnings.extend(
        _check_domain_list_warnings(config.allowed_domains, "allowed_domains")
    )

    global_allowed_cmds = set(
        PolicyEngine._expand_allowed_shell_commands(
            config.shell_guard.secret_taint_allowed_commands
        )
    )
    for server_name, override in config.per_server_overrides.items():
        prefix = f"per_server_overrides.{server_name}"
        for pattern in override.sensitive_file_patterns:
            normalized = pattern.strip().lower().replace("\\", "/")
            if normalized in _OVERLY_BROAD_SENSITIVE_PATTERNS:
                warnings.append(
                    f"Overly broad {prefix}.sensitive_file_patterns entry {pattern!r} may cause false-positive SECRET_TAINT."
                )

        if override.allowed_domains is not None:
            warnings.extend(
                _check_domain_list_warnings(
                    override.allowed_domains, f"{prefix}.allowed_domains"
                )
            )
            if config.allowed_domains:
                warnings.extend(
                    f"{prefix}.allowed_domains entry {entry!r} cannot match global allowed_domains and will have no effect."
                    for entry in override.allowed_domains
                    if not any(
                        _domain_pattern_can_intersect(entry, g_entry)
                        for g_entry in config.allowed_domains
                    )
                )

        if (
            override.shell_guard is not None
            and override.shell_guard.secret_taint_allowed_commands is not None
            and config.shell_guard.secret_taint_mode == "allowlist"
        ):
            warnings.extend(
                f"{prefix}.shell_guard.secret_taint_allowed_commands entry {cmd!r} "
                "is not in global shell_guard.secret_taint_allowed_commands and will be ignored."
                for cmd in PolicyEngine._expand_allowed_shell_commands(
                    override.shell_guard.secret_taint_allowed_commands
                )
                if cmd not in global_allowed_cmds
            )

    return warnings


def _format_validation_error(error: ValidationError) -> str:
    lines = ["Policy validation failed:"]
    for item in error.errors():
        loc = ".".join(str(part) for part in item.get("loc", ())) or "<root>"
        lines.append(f"  - {loc}: {item.get('msg', 'invalid value')}")
    return "\n".join(lines)


def run_policy_check(
    policy_path: Path | None,
    *,
    profile: str | None = None,
) -> int:
    """Execute `intentguard policy check`."""
    try:
        config, resolved_path = load_policy_config(policy_path, profile=profile)
    except ValidationError as error:
        print(_format_validation_error(error), file=sys.stderr)
        return 1
    except (OSError, yaml.YAMLError, ValueError) as error:
        print(f"Policy check failed: {error}", file=sys.stderr)
        return 1

    print(f"Policy valid: {resolved_path}")
    for warning in collect_policy_warnings(config):
        print(f"WARNING: {warning}")
    return 0


_MAX_REPLAY_EVENTS = 10000
_SEVERITY_RANK = {
    Decision.ALLOW.value: 0,
    Decision.ASK_USER.value: 1,
    Decision.DENY.value: 2,
}


def _evaluate_engine_request(
    engine: PolicyEngine,
    *,
    scope: str,
    tool_name: str,
    action: str = "tool_call",
    args: dict[str, Any] | None = None,
    path: str | None = None,
    command: str | None = None,
    state: str = "CLEAN",
    server_name: str | None = None,
    annotations: dict[str, Any] | None = None,
) -> dict[str, object]:
    """Evaluate one simulated request against an existing PolicyEngine instance."""
    try:
        taint_state = TaintState[state]
    except KeyError as error:
        raise ValueError(f"Unknown taint state: {state}") from error

    if taint_state == TaintState.UNTRUSTED_INPUT:
        engine.state.mark_untrusted(
            scope, "Simulated UNTRUSTED_INPUT state for dry-run policy evaluation."
        )
    elif taint_state == TaintState.SECRET_TAINT:
        engine.state.mark_secret(
            scope, "Simulated SECRET_TAINT state for dry-run policy evaluation."
        )

    extracted_paths: list[str] = []
    if path is not None:
        candidate_paths: list[str | None] = [path]
    elif action in {"read_file", "write_file"} and isinstance(args, dict):
        extracted_paths = list(extract_paths_from_arguments(args))
        candidate_paths = list(extracted_paths) if extracted_paths else [None]
    else:
        candidate_paths = [None]

    severity_rank = {Decision.ALLOW: 0, Decision.ASK_USER: 1, Decision.DENY: 2}
    state_before = engine.state.get_state(scope).name
    best_decision = Decision.ALLOW
    best_reason = ""
    best_rule = engine.last_matched_rule
    best_metadata: dict[str, Any] | None = None
    all_reasons: list[str] = []

    for candidate_path in candidate_paths:
        eval_decision, eval_reason = engine.evaluate(
            PolicyRequest(
                scope=scope,
                action=action,
                path=candidate_path,
                command=command,
                tool_name=tool_name,
                tool_annotations=annotations,
                outbound=args,
                server_name=server_name,
            )
        )
        if eval_reason and eval_reason not in all_reasons:
            all_reasons.append(eval_reason)
        if candidate_path == candidate_paths[0] or (
            severity_rank[eval_decision] > severity_rank[best_decision]
        ):
            best_decision = eval_decision
            best_reason = eval_reason
            best_rule = engine.last_matched_rule
            best_metadata = (
                dict(engine.last_decision_metadata)
                if engine.last_decision_metadata is not None
                else None
            )

    if len(candidate_paths) > 1 and len(all_reasons) > 1:
        best_reason = " | ".join(all_reasons)

    state_after = engine.state.get_state(scope).name
    result: dict[str, object] = {
        "decision": best_decision.value,
        "reason": best_reason,
        "tool": tool_name,
        "action": action,
        "state": state_before,
        "state_before": state_before,
        "state_after": state_after,
        "server_name": server_name,
        "server_override_applied": engine.has_server_override(server_name),
        "matched_rule": best_rule,
        "metadata": best_metadata,
    }
    if extracted_paths:
        result["extracted_paths"] = extracted_paths
    return result


def explain_policy_decision(
    *,
    workspace: Path,
    policy_path: Path | None,
    profile: str | None = None,
    tool_name: str,
    action: str = "tool_call",
    args: dict[str, Any] | None = None,
    path: str | None = None,
    command: str | None = None,
    state: str = "CLEAN",
    server_name: str | None = None,
    annotations: dict[str, Any] | None = None,
) -> dict[str, object]:
    """Evaluate a dry-run policy request without starting servers or writing to AuditDB."""
    config, _ = load_policy_config(policy_path, profile=profile)
    engine = PolicyEngine(workspace, config=config)
    return _evaluate_engine_request(
        engine,
        scope="policy-explain",
        tool_name=tool_name,
        action=action,
        args=args,
        path=path,
        command=command,
        state=state,
        server_name=server_name,
        annotations=annotations,
    )


def _parse_json_object(raw: str | None, flag_name: str) -> dict[str, Any] | None:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"{flag_name} must be valid JSON: {error}") from error
    if not isinstance(parsed, dict):
        raise ValueError(f"{flag_name} must be a JSON object.")
    return parsed


def run_policy_explain(
    *,
    policy_path: Path | None,
    profile: str | None = None,
    tool_name: str,
    action: str = "tool_call",
    args_json: str | None = None,
    path: str | None = None,
    command: str | None = None,
    state: str = "CLEAN",
    server_name: str | None = None,
    annotations_json: str | None = None,
    as_json: bool = False,
) -> int:
    """Execute `intentguard policy explain`."""
    try:
        parsed_args = _parse_json_object(args_json, "--args")
        parsed_annotations = _parse_json_object(annotations_json, "--annotations")
        result = explain_policy_decision(
            workspace=Path.cwd(),
            policy_path=policy_path,
            profile=profile,
            tool_name=tool_name,
            action=action,
            args=parsed_args,
            path=path,
            command=command,
            state=state,
            server_name=server_name,
            annotations=parsed_annotations,
        )
    except ValidationError as error:
        print(_format_validation_error(error), file=sys.stderr)
        return 1
    except (OSError, yaml.YAMLError, ValueError) as error:
        print(f"Policy explain failed: {error}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0

    print(f"Decision: {result['decision']}")
    print(f"Reason: {result['reason']}")
    print(f"State: {result['state_before']} -> {result['state_after']}")
    print(f"Tool: {result['tool']} (action={result['action']})")
    if result["server_name"] is not None:
        override_note = "override applied" if result["server_override_applied"] else "no override"
        print(f"Server: {result['server_name']} ({override_note})")
    if result["matched_rule"]:
        print(f"Rule: {result['matched_rule']}")
    if result["metadata"] is not None:
        print(f"Metadata: {json.dumps(result['metadata'], ensure_ascii=False)}")
    return 0


def _normalize_baseline_decision(raw: object) -> str:
    text = str(raw or "").strip().upper()
    if text in {"ALLOW", "ALLOW_ONCE", "DECLASSIFIED"}:
        return Decision.ALLOW.value
    if text in {"DENY", "DENIED", "TOOL_SCHEMA_DRIFT_DENIED"}:
        return Decision.DENY.value
    return Decision.ASK_USER.value


def _load_replay_events_from_db(
    database_path: Path, *, limit: int
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with AuditDB(database_path, read_only=True) as database:
        for row in database.recent_approval_events(limit=limit):
            raw_args = row.get("arguments_json")
            parsed_args: dict[str, Any] = {}
            if isinstance(raw_args, str) and raw_args.strip():
                try:
                    loaded = json.loads(raw_args)
                    if isinstance(loaded, dict):
                        parsed_args = loaded
                except json.JSONDecodeError:
                    parsed_args = {}
            tool_name = str(row.get("tool_name") or "tool")
            events.append(
                {
                    "tool_name": tool_name,
                    "action": operation_for_tool(tool_name, parsed_args),
                    "args": parsed_args,
                    "path": None,
                    "command": None,
                    "state": str(row.get("taint_state") or "CLEAN"),
                    "server_name": (
                        str(row["server_name"])
                        if row.get("server_name") is not None
                        else None
                    ),
                    "annotations": None,
                    "decision": row.get("decision"),
                }
            )
    return events


def _load_replay_events_from_jsonl(
    input_path: Path, *, limit: int
) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with input_path.open("r", encoding="utf-8") as handle:
        for lineno, raw_line in enumerate(handle, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                loaded = json.loads(stripped)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON in {input_path} line {lineno}: {error}"
                ) from error
            if not isinstance(loaded, dict):
                raise ValueError(
                    f"Replay trace entry in {input_path} line {lineno} must be a JSON object."
                )
            tool_name = str(loaded.get("tool") or loaded.get("tool_name") or "")
            if not tool_name:
                raise ValueError(
                    f"Replay trace entry in {input_path} line {lineno} is missing tool/tool_name."
                )
            raw_args = loaded.get("args", loaded.get("arguments"))
            parsed_args = raw_args if isinstance(raw_args, dict) else {}
            raw_command = loaded.get("command")
            command = str(raw_command) if raw_command is not None else None
            raw_action = loaded.get("action")
            action = (
                str(raw_action)
                if raw_action is not None
                else ("shell" if command is not None else operation_for_tool(tool_name, parsed_args))
            )
            raw_path = loaded.get("path")
            path = str(raw_path) if raw_path is not None else None
            raw_annotations = loaded.get("annotations")
            annotations = raw_annotations if isinstance(raw_annotations, dict) else None
            raw_server = loaded.get("server_name")
            events.append(
                {
                    "tool_name": tool_name,
                    "action": action,
                    "args": parsed_args,
                    "path": path,
                    "command": command,
                    "state": str(loaded.get("state") or loaded.get("taint_state") or "CLEAN"),
                    "server_name": str(raw_server) if raw_server is not None else None,
                    "annotations": annotations,
                    "decision": loaded.get("decision"),
                }
            )
            if len(events) >= _MAX_REPLAY_EVENTS:
                break
    return events[-limit:]


def replay_policy(
    *,
    workspace: Path,
    policy_path: Path | None = None,
    profile: str | None = None,
    baseline_policy_path: Path | None = None,
    baseline_profile: str | None = None,
    database_path: Path | None = None,
    input_path: Path | None = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Simulate a candidate policy offline against AuditDB approval events or a JSONL trace."""
    if limit < 1 or limit > _MAX_REPLAY_EVENTS:
        raise ValueError(f"limit must be between 1 and {_MAX_REPLAY_EVENTS}.")
    if database_path is None and input_path is None:
        raise ValueError("Provide either --db or --input for policy replay.")

    candidate_config, resolved_candidate = load_policy_config(
        policy_path, profile=profile
    )
    candidate_engine = PolicyEngine(workspace, config=candidate_config)

    baseline_engine: PolicyEngine | None = None
    baseline_source = "recorded"
    if baseline_policy_path is not None or baseline_profile is not None:
        baseline_config, resolved_baseline = load_policy_config(
            baseline_policy_path, profile=baseline_profile
        )
        baseline_engine = PolicyEngine(workspace, config=baseline_config)
        baseline_source = str(resolved_baseline)

    if input_path is not None:
        events = _load_replay_events_from_jsonl(input_path, limit=limit)
    elif database_path is not None:
        events = _load_replay_events_from_db(database_path, limit=limit)
    else:
        raise ValueError("Provide either --db or --input for policy replay.")

    unchanged = 0
    newly_blocked = 0
    newly_allowed = 0
    diffs: list[dict[str, object]] = []

    for idx, event in enumerate(events):
        cand_res = _evaluate_engine_request(
            candidate_engine,
            scope=f"policy-replay-{idx}",
            tool_name=str(event["tool_name"]),
            action=str(event["action"]),
            args=event["args"],
            path=event["path"],
            command=event["command"],
            state=str(event["state"]),
            server_name=event["server_name"],
            annotations=event["annotations"],
        )
        cand_decision = str(cand_res["decision"])

        if baseline_engine is not None:
            base_res = _evaluate_engine_request(
                baseline_engine,
                scope=f"policy-replay-base-{idx}",
                tool_name=str(event["tool_name"]),
                action=str(event["action"]),
                args=event["args"],
                path=event["path"],
                command=event["command"],
                state=str(event["state"]),
                server_name=event["server_name"],
                annotations=event["annotations"],
            )
            base_decision = str(base_res["decision"])
        else:
            base_decision = _normalize_baseline_decision(event.get("decision"))

        cand_rank = _SEVERITY_RANK[cand_decision]
        base_rank = _SEVERITY_RANK[base_decision]
        if cand_rank == base_rank:
            unchanged += 1
            continue
        if cand_rank > base_rank:
            newly_blocked += 1
        else:
            newly_allowed += 1
        diffs.append(
            {
                "tool_name": event["tool_name"],
                "taint_state": event["state"],
                "baseline_decision": base_decision,
                "candidate_decision": cand_decision,
                "candidate_reason": cand_res["reason"],
                "server_name": event["server_name"],
            }
        )

    return {
        "policy_path": str(resolved_candidate),
        "baseline_source": baseline_source,
        "total": len(events),
        "unchanged": unchanged,
        "newly_blocked": newly_blocked,
        "newly_allowed": newly_allowed,
        "diffs": diffs,
    }


def run_policy_replay(
    *,
    workspace: Path,
    policy_path: Path | None = None,
    profile: str | None = None,
    baseline_policy_path: Path | None = None,
    baseline_profile: str | None = None,
    database_path: Path | None = None,
    input_path: Path | None = None,
    limit: int = 200,
    as_json: bool = False,
) -> int:
    """Execute `intentguard policy replay` strictly read-only."""
    try:
        report = replay_policy(
            workspace=workspace,
            policy_path=policy_path,
            profile=profile,
            baseline_policy_path=baseline_policy_path,
            baseline_profile=baseline_profile,
            database_path=database_path,
            input_path=input_path,
            limit=limit,
        )
    except ValidationError as error:
        print(_format_validation_error(error), file=sys.stderr)
        return 1
    except (FileNotFoundError, OSError, yaml.YAMLError, ValueError) as error:
        print(f"Policy replay failed: {error}", file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    print(f"Policy: {report['policy_path']}")
    print(f"Baseline: {report['baseline_source']}")
    print(
        f"Replayed {report['total']} event(s): "
        f"unchanged={report['unchanged']}, "
        f"newly_blocked={report['newly_blocked']}, "
        f"newly_allowed={report['newly_allowed']}"
    )
    for item in report["diffs"][:50]:
        server_note = f" server={item['server_name']}" if item.get("server_name") else ""
        print(
            f"  - {item['tool_name']} [{item['taint_state']}{server_note}]: "
            f"{item['baseline_decision']} -> {item['candidate_decision']} ({item['candidate_reason']})"
        )
    return 0
