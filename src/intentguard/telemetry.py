"""Optional, zero-overhead OpenTelemetry tracing and metrics for IntentGuard."""

from __future__ import annotations

import importlib
import math
import os
import re
import threading
from dataclasses import dataclass
from typing import Literal, Protocol
from urllib.parse import unquote, urlsplit, urlunsplit

from intentguard import __version__


class TelemetryConfigError(RuntimeError):
    """Raised when OpenTelemetry configuration or optional dependencies are invalid."""


ALLOWED_SPAN_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "mcp.method",
        "mcp.tool",
        "intentguard.server",
        "intentguard.transport",
        "intentguard.decision",
        "intentguard.taint_state",
        "intentguard.sandbox",
        "intentguard.reason_code",
        "intentguard.schema_drift",
    }
)

_VALID_TRANSPORTS: frozenset[str] = frozenset({"stdio", "http", "sse"})
_VALID_TAINT_STATES: frozenset[str] = frozenset(
    {"CLEAN", "UNTRUSTED_INPUT", "SECRET_TAINT"}
)
_VALID_SANDBOXES: frozenset[str] = frozenset({"off", "bwrap", "seatbelt"})
_VALID_DECISIONS: frozenset[str] = frozenset(
    {
        "ALLOW",
        "DENY",
        "ASK_USER",
        "ALLOW_ONCE",
        "DECLASSIFIED",
        "APPROVE_REPIN",
        "DENIED",
        "TOOL_SCHEMA_DRIFT",
        "TOOL_SCHEMA_DRIFT_DENIED",
        "SECRET_DETECTED",
        "ERROR",
        "PASS",
    }
)
_ERROR_DECISIONS: frozenset[str] = frozenset(
    {"DENY", "DENIED", "TOOL_SCHEMA_DRIFT_DENIED", "ERROR"}
)
_VALID_HITL_DECISIONS: frozenset[str] = frozenset(
    {"ALLOW_ONCE", "DECLASSIFY", "APPROVE_REPIN", "DENY"}
)
_VALID_HITL_SOURCES: frozenset[str] = frozenset({"dashboard", "tty", "interceptor"})
_VALID_RESET_ACTORS: frozenset[str] = frozenset({"dashboard", "cli", "interceptor"})

_MAX_LABEL_LENGTH = 64
_MAX_SERVER_LABELS = 128

_KNOWN_MCP_METHODS: frozenset[str] = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "ping",
        "tools/list",
        "tools/call",
        "resources/list",
        "resources/read",
        "resources/subscribe",
        "resources/unsubscribe",
        "resources/templates/list",
        "prompts/list",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
        "roots/list",
        "sampling/createMessage",
        "elicitation/create",
        "notifications/cancelled",
        "notifications/progress",
        "notifications/resources/list_changed",
        "notifications/resources/updated",
        "notifications/tools/list_changed",
        "notifications/prompts/list_changed",
        "notifications/message",
        "client/response",
        "server/response",
        "sse/endpoint",
    }
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_SAFE_METHOD_RE = re.compile(r"^[A-Za-z0-9_./-]{1,64}$")
_SAFE_REASON_CODE_RE = re.compile(r"^[A-Z0-9_]{1,64}$")

_SECRET_PATTERN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Za-z0-9])(?:Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"(?<![A-Za-z0-9])sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"(?<![A-Za-z0-9])pk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(
        r"(?:api[_-]?key|access[_-]?token|secret|password|passwd|auth[_-]?token)\s*[:=]\s*\S+",
        re.IGNORECASE,
    ),
)

_OTEL_INSTALL_HINT = (
    'OpenTelemetry support requires optional dependencies that are not installed. '
    'Install them with: pip install "intentguard-mcp[otel]"'
)


def _has_control_or_whitespace(value: str, *, allow_space: bool = False) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x20 or code == 0x7F:
            return True
        if ch.isspace() and not (allow_space and ch == " "):
            return True
    return False


def validate_otel_endpoint(endpoint: str) -> str:
    """Validate an OTLP HTTP/HTTPS collector endpoint URL."""
    if not isinstance(endpoint, str):
        raise TelemetryConfigError("OTLP endpoint must be a string URL.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in endpoint):
        raise TelemetryConfigError(
            "OTLP endpoint must not contain control characters."
        )
    trimmed = endpoint.strip()
    if not trimmed:
        raise TelemetryConfigError("OTLP endpoint cannot be empty.")
    if "\\" in endpoint or _has_control_or_whitespace(trimmed):
        raise TelemetryConfigError(
            "OTLP endpoint must not contain control characters, whitespace, or backslashes."
        )
    lowered = trimmed.lower()
    if any(tok in lowered for tok in ("%0d", "%0a", "%00", "%5c")):
        raise TelemetryConfigError(
            "OTLP endpoint must not contain encoded control characters or backslashes."
        )
    try:
        parsed = urlsplit(trimmed)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise TelemetryConfigError(f"Invalid OTLP endpoint URL: {error}") from error
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise TelemetryConfigError(
            "OTLP endpoint must be a valid http:// or https:// URL with a hostname."
        )
    if parsed.netloc.endswith(":"):
        raise TelemetryConfigError("OTLP endpoint port cannot be empty.")
    if port is not None and not (1 <= port <= 65535):
        raise TelemetryConfigError("OTLP endpoint port must be between 1 and 65535.")
    if parsed.username is not None or parsed.password is not None:
        raise TelemetryConfigError(
            "OTLP endpoint must not contain embedded credentials."
        )
    if parsed.query or parsed.fragment:
        raise TelemetryConfigError(
            "OTLP endpoint must not contain URL query parameters or fragments."
        )
    decoded_path = unquote(parsed.path)
    if "\\" in decoded_path or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded_path
    ):
        raise TelemetryConfigError(
            "OTLP endpoint path must not contain control characters or backslashes."
        )
    if any(segment == ".." for segment in parsed.path.split("/")) or any(
        segment == ".." for segment in decoded_path.split("/")
    ):
        raise TelemetryConfigError(
            "OTLP endpoint path must not contain parent traversal segments."
        )
    return trimmed


def derive_otlp_signal_endpoint(
    base_endpoint: str, signal: Literal["traces", "metrics"]
) -> str:
    """Derive a signal-specific OTLP/HTTP endpoint (/v1/traces or /v1/metrics)."""
    validated = validate_otel_endpoint(base_endpoint)
    parsed = urlsplit(validated)
    path = parsed.path.rstrip("/")
    path_lower = path.lower()
    suffix = f"/v1/{signal}"
    other_suffix = "/v1/metrics" if signal == "traces" else "/v1/traces"
    if path_lower.endswith(suffix):
        new_path = path[: -len(suffix)] + suffix
    elif path_lower.endswith(other_suffix):
        new_path = path[: -len(other_suffix)] + suffix
    elif path_lower.endswith("/v1"):
        new_path = path[:-3] + suffix
    else:
        new_path = (path + suffix) if path else suffix
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, new_path, "", ""))


def redact_endpoint_for_display(raw_endpoint: str) -> str:
    """Return a credential/query/fragment-free endpoint string for safe diagnostics."""
    if not isinstance(raw_endpoint, str):
        return "[invalid-endpoint]"
    cleaned = _ZERO_WIDTH_RE.sub("", raw_endpoint)
    cleaned = "".join(ch for ch in cleaned if 0x20 <= ord(ch) != 0x7F).strip()
    if not cleaned:
        return "[invalid-endpoint]"
    cleaned = cleaned.split("?", 1)[0].split("#", 1)[0]
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return "[invalid-endpoint]"
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if not scheme or not hostname:
        return "[invalid-endpoint]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    if ":" in hostname and not hostname.startswith("["):
        hostname = f"[{hostname}]"
    netloc = f"{hostname}:{port}" if port is not None else hostname
    safe_path = parsed.path.split("?", 1)[0].split("#", 1)[0]
    return urlunsplit((scheme, netloc, safe_path, "", ""))


def sanitize_telemetry_label(
    value: object, *, default: str = "unknown", max_length: int = _MAX_LABEL_LENGTH
) -> str:
    """Sanitize a bounded telemetry identifier without leaking secrets, queries, or control chars."""
    if not isinstance(value, str):
        return default
    text = _ZERO_WIDTH_RE.sub("", value).strip()
    if not text:
        return default
    if any(pattern.search(text) for pattern in _SECRET_PATTERN_RES):
        return "[REDACTED]"
    if "://" in text:
        try:
            parsed = urlsplit(text)
            if parsed.hostname:
                text = f"{parsed.hostname}{parsed.path or ''}"
        except ValueError:
            pass
    text = text.split("?", 1)[0].split("#", 1)[0]
    if "@" in text and not text.startswith("@"):
        text = text.rsplit("@", 1)[-1]
    cleaned = "".join(
        ch for ch in text if 0x20 <= ord(ch) != 0x7F
    ).strip()
    if not cleaned:
        return default
    if any(pattern.search(cleaned) for pattern in _SECRET_PATTERN_RES):
        return "[REDACTED]"
    if len(cleaned) > max_length:
        return cleaned[:max_length]
    return cleaned


def _sanitize_mcp_method(method: object) -> str:
    if isinstance(method, str) and method in _KNOWN_MCP_METHODS:
        return method
    cleaned = sanitize_telemetry_label(method, default="unknown", max_length=_MAX_LABEL_LENGTH)
    if cleaned == "[REDACTED]":
        return "redacted"
    if not _SAFE_METHOD_RE.match(cleaned) or ".." in cleaned:
        return "custom/invalid"
    return cleaned


def _bounded_enum(value: object, allowed: frozenset[str], default: str) -> str:
    if isinstance(value, str) and value in allowed:
        return value
    return default


def classify_reason_code(
    reason: str | None,
    decision: str | None = None,
    *,
    canary_detected: bool = False,
    schema_drift: bool = False,
    upstream_error: bool = False,
) -> str:
    """Map an internal policy reason to a fixed, non-sensitive reason code constant."""
    if upstream_error or decision == "ERROR":
        return "UPSTREAM_ERROR"
    if canary_detected:
        return "CANARY_DETECTED"
    if decision == "SECRET_DETECTED":
        return "SECRET_DETECTED"
    if decision == "TOOL_SCHEMA_DRIFT_DENIED":
        return "TOOL_SCHEMA_DRIFT_DENIED"
    if decision == "TOOL_SCHEMA_DRIFT" or (
        schema_drift and decision not in {"DENY", "DENIED"}
    ):
        return "TOOL_SCHEMA_DRIFT"

    lowered = reason.lower() if isinstance(reason, str) else ""

    if "canary" in lowered or "previously observed sensitive" in lowered:
        return "CANARY_DETECTED"
    if "secret pattern" in lowered or "registered as canary" in lowered:
        return "SECRET_DETECTED"
    if "schema drift" in lowered:
        if decision in {"DENY", "DENIED", "TOOL_SCHEMA_DRIFT_DENIED"}:
            return "TOOL_SCHEMA_DRIFT_DENIED"
        return "TOOL_SCHEMA_DRIFT"
    if "secret_taint" in lowered and "declassif" in lowered:
        return "DECLASSIFY_SECRET_TAINT_FORBIDDEN"
    if "no-access policy" in lowered or "no_access" in lowered:
        return "NO_ACCESS_PATH"
    if "protected by policy" in lowered or "protected path" in lowered:
        return "PROTECTED_PATH"
    if "outside the workspace" in lowered or "workspace" in lowered and "escape" in lowered:
        return "WORKSPACE_ESCAPE"
    if "sensitive file" in lowered:
        return "SENSITIVE_FILE_READ"
    if "untrusted-path" in lowered or "untrusted file" in lowered:
        return "UNTRUSTED_PATH"
    if "allowed_domains" in lowered or "domain" in lowered and "allow" in lowered:
        return "DOMAIN_NOT_ALLOWED"
    if "external network access is blocked for tainted" in lowered or (
        "external network" in lowered and "tainted" in lowered
    ):
        return "TAINTED_EXTERNAL_NETWORK"
    if "external network tool" in lowered:
        return "EXTERNAL_NETWORK_TOOL"
    if "shell" in lowered or "command" in lowered or "allowlist" in lowered:
        if decision in {"DENY", "DENIED"}:
            return "SHELL_GUARD_DENY"
        if decision == "ASK_USER":
            return "SHELL_GUARD_ASK"
    if "sampling" in lowered:
        return "SAMPLING_BLOCKED"
    if "already pending" in lowered or "duplicate" in lowered:
        return "DUPLICATE_REQUEST_ID"
    if (
        "resource uri" in lowered
        or "resource port" in lowered
        or "non-empty uri" in lowered
        or "unsupported resource" in lowered
        or "legacy sse endpoint" in lowered
    ):
        return "INVALID_RESOURCE_URI"
    if decision == "ALLOW_ONCE":
        return "APPROVAL_ALLOWED_ONCE"
    if decision == "DECLASSIFIED":
        return "APPROVAL_DECLASSIFIED"
    if decision == "APPROVE_REPIN":
        return "APPROVAL_REPINNED"
    if decision == "DENIED":
        return "APPROVAL_DENIED"
    if decision in {"ALLOW", "PASS"}:
        return "POLICY_ALLOW"
    if decision == "ASK_USER":
        return "POLICY_ASK_USER"
    if decision == "DENY":
        return "POLICY_DENY"
    return "UNSPECIFIED"


@dataclass(frozen=True)
class TelemetryConfig:
    """Configuration for optional OpenTelemetry tracing and metrics."""

    enabled: bool = False
    endpoint: str | None = None
    service_name: str | None = None
    export_timeout_seconds: float = 2.0
    shutdown_timeout_ms: int = 2000

    def __post_init__(self) -> None:
        if self.endpoint is not None:
            validated = validate_otel_endpoint(self.endpoint)
            object.__setattr__(self, "endpoint", validated)
            if not self.enabled:
                raise TelemetryConfigError("--otel-endpoint requires --otel.")
        if (
            isinstance(self.export_timeout_seconds, bool)
            or not isinstance(self.export_timeout_seconds, (int, float))
            or not math.isfinite(self.export_timeout_seconds)
            or self.export_timeout_seconds <= 0
        ):
            raise TelemetryConfigError(
                "export_timeout_seconds must be a positive finite number."
            )
        if (
            isinstance(self.shutdown_timeout_ms, bool)
            or not isinstance(self.shutdown_timeout_ms, int)
            or self.shutdown_timeout_ms <= 0
        ):
            raise TelemetryConfigError(
                "shutdown_timeout_ms must be a positive integer."
            )
        if self.service_name is not None:
            if not isinstance(self.service_name, str) or not self.service_name.strip():
                raise TelemetryConfigError("OTEL service name cannot be empty.")
            if _has_control_or_whitespace(self.service_name, allow_space=True):
                raise TelemetryConfigError(
                    "OTEL service name must not contain control characters."
                )

    def resolved_endpoint(self) -> str | None:
        if self.endpoint is not None:
            return self.endpoint
        raw_env_endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "")
        if raw_env_endpoint.strip() or (
            raw_env_endpoint and any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_env_endpoint)
        ):
            return validate_otel_endpoint(raw_env_endpoint)
        for signal_var in (
            "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
        ):
            raw_signal = os.environ.get(signal_var, "")
            if raw_signal.strip() or (
                raw_signal and any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_signal)
            ):
                validate_otel_endpoint(raw_signal)
        return None

    def resolved_service_name(self) -> str:
        raw = self.service_name
        if raw is None:
            raw = os.environ.get("OTEL_SERVICE_NAME", "")
        if not isinstance(raw, str):
            return "intentguard"
        if _has_control_or_whitespace(raw, allow_space=True):
            raise TelemetryConfigError(
                "OTEL_SERVICE_NAME must not contain control characters."
            )
        cleaned = raw.strip()
        if not cleaned:
            return "intentguard"
        return cleaned[:128]


class TelemetryRecorder(Protocol):
    """Interface implemented by no-op and OpenTelemetry recorders."""

    @property
    def enabled(self) -> bool: ...

    def record_intercept(
        self,
        *,
        method: str,
        tool_name: str | None = None,
        server: str = "unknown",
        transport: str = "unknown",
        decision: str = "ALLOW",
        taint_state: str = "CLEAN",
        sandbox: str = "off",
        reason_code: str = "POLICY_ALLOW",
        schema_drift: bool = False,
        duration_ms: float = 0.0,
        start_time_ns: int | None = None,
        end_time_ns: int | None = None,
        upstream_error: bool = False,
        record_decision_metric: bool = True,
    ) -> None: ...

    def record_canary_block(
        self,
        *,
        transport: str,
        server: str,
        taint_state: str,
    ) -> None: ...

    def record_hitl_decision(
        self,
        *,
        decision: str,
        transport: str,
        source: str = "interceptor",
    ) -> None: ...

    def record_session_reset(
        self,
        *,
        actor: str = "dashboard",
        reset_all: bool = True,
    ) -> None: ...

    def shutdown(self) -> None: ...


class NoOpTelemetryRecorder:
    """Zero-overhead no-op telemetry recorder used when --otel is disabled."""

    @property
    def enabled(self) -> bool:
        return False

    def record_intercept(
        self,
        *,
        method: str,
        tool_name: str | None = None,
        server: str = "unknown",
        transport: str = "unknown",
        decision: str = "ALLOW",
        taint_state: str = "CLEAN",
        sandbox: str = "off",
        reason_code: str = "POLICY_ALLOW",
        schema_drift: bool = False,
        duration_ms: float = 0.0,
        start_time_ns: int | None = None,
        end_time_ns: int | None = None,
        upstream_error: bool = False,
        record_decision_metric: bool = True,
    ) -> None:
        return None

    def record_canary_block(
        self,
        *,
        transport: str,
        server: str,
        taint_state: str,
    ) -> None:
        return None

    def record_hitl_decision(
        self,
        *,
        decision: str,
        transport: str,
        source: str = "interceptor",
    ) -> None:
        return None

    def record_session_reset(
        self,
        *,
        actor: str = "dashboard",
        reset_all: bool = True,
    ) -> None:
        return None

    def shutdown(self) -> None:
        return None


NOOP_TELEMETRY = NoOpTelemetryRecorder()


class _FallbackStatusCode:
    OK = "OK"
    ERROR = "ERROR"


@dataclass(frozen=True)
class _FallbackStatus:
    status_code: object
    description: str | None = None


def _resolve_status_types() -> tuple[type, object]:
    try:
        trace_mod = importlib.import_module("opentelemetry.trace")
        return trace_mod.Status, trace_mod.StatusCode
    except (ImportError, AttributeError):
        return _FallbackStatus, _FallbackStatusCode


class OTelTelemetryRecorder:
    """Lazy-loading OpenTelemetry recorder emitting redacted spans and metrics."""

    def __init__(
        self,
        config: TelemetryConfig | None = None,
        *,
        tracer_provider: object | None = None,
        meter_provider: object | None = None,
    ) -> None:
        self.config = config or TelemetryConfig(enabled=True)
        self._shutdown_lock = threading.Lock()
        self._shutdown_done = False
        self._servers_lock = threading.Lock()
        self._seen_servers: set[str] = set()

        endpoint = self.config.resolved_endpoint()
        service_name = self.config.resolved_service_name()

        if tracer_provider is None or meter_provider is None:
            try:
                resources_mod = importlib.import_module("opentelemetry.sdk.resources")
                sdk_trace_mod = importlib.import_module("opentelemetry.sdk.trace")
                sdk_trace_export_mod = importlib.import_module(
                    "opentelemetry.sdk.trace.export"
                )
                sdk_metrics_mod = importlib.import_module("opentelemetry.sdk.metrics")
                sdk_metrics_export_mod = importlib.import_module(
                    "opentelemetry.sdk.metrics.export"
                )
                otlp_trace_mod = importlib.import_module(
                    "opentelemetry.exporter.otlp.proto.http.trace_exporter"
                )
                otlp_metric_mod = importlib.import_module(
                    "opentelemetry.exporter.otlp.proto.http.metric_exporter"
                )
            except (ImportError, ModuleNotFoundError) as error:
                raise TelemetryConfigError(_OTEL_INSTALL_HINT) from error

            resource = resources_mod.Resource.create({"service.name": service_name})
            timeout_sec = self.config.export_timeout_seconds
            timeout_ms = self.config.shutdown_timeout_ms

            if tracer_provider is None:
                trace_kwargs: dict[str, object] = {"timeout": timeout_sec}
                if endpoint is not None:
                    trace_kwargs["endpoint"] = derive_otlp_signal_endpoint(
                        endpoint, "traces"
                    )
                span_exporter = otlp_trace_mod.OTLPSpanExporter(**trace_kwargs)
                span_processor = sdk_trace_export_mod.BatchSpanProcessor(
                    span_exporter,
                    export_timeout_millis=timeout_ms,
                    schedule_delay_millis=1000,
                )
                built_tracer_provider = sdk_trace_mod.TracerProvider(resource=resource)
                built_tracer_provider.add_span_processor(span_processor)
                tracer_provider = built_tracer_provider

            if meter_provider is None:
                metric_kwargs: dict[str, object] = {"timeout": timeout_sec}
                if endpoint is not None:
                    metric_kwargs["endpoint"] = derive_otlp_signal_endpoint(
                        endpoint, "metrics"
                    )
                metric_exporter = otlp_metric_mod.OTLPMetricExporter(**metric_kwargs)
                metric_reader = sdk_metrics_export_mod.PeriodicExportingMetricReader(
                    metric_exporter,
                    export_interval_millis=10000,
                    export_timeout_millis=timeout_ms,
                )
                meter_provider = sdk_metrics_mod.MeterProvider(
                    resource=resource,
                    metric_readers=[metric_reader],
                )

        self._tracer_provider = tracer_provider
        self._meter_provider = meter_provider
        self._status_cls, self._status_code = _resolve_status_types()

        self._tracer = self._tracer_provider.get_tracer("intentguard", __version__)  # type: ignore[attr-defined]
        self._meter = self._meter_provider.get_meter("intentguard", __version__)  # type: ignore[attr-defined]

        self._decisions_counter = self._meter.create_counter(  # type: ignore[attr-defined]
            "intentguard.decisions.total",
            unit="1",
            description="Total IntentGuard policy decisions.",
        )
        self._canary_blocks_counter = self._meter.create_counter(  # type: ignore[attr-defined]
            "intentguard.canary.blocks.total",
            unit="1",
            description="Total IntentGuard canary exfiltration blocks.",
        )
        self._intercept_duration_hist = self._meter.create_histogram(  # type: ignore[attr-defined]
            "intentguard.intercept.duration_ms",
            unit="ms",
            description="IntentGuard MCP interception latency in milliseconds.",
        )
        self._session_resets_counter = self._meter.create_counter(  # type: ignore[attr-defined]
            "intentguard.session.resets.total",
            unit="1",
            description="Total human-initiated session taint resets.",
        )
        self._hitl_decisions_counter = self._meter.create_counter(  # type: ignore[attr-defined]
            "intentguard.hitl.decisions.total",
            unit="1",
            description="Total HITL approval decisions.",
        )

    @property
    def enabled(self) -> bool:
        return True

    def _bounded_server_label(self, server: str) -> str:
        safe = sanitize_telemetry_label(server, default="unknown")
        with self._servers_lock:
            if safe in self._seen_servers:
                return safe
            if len(self._seen_servers) >= _MAX_SERVER_LABELS:
                return "other"
            self._seen_servers.add(safe)
            return safe

    def record_intercept(
        self,
        *,
        method: str,
        tool_name: str | None = None,
        server: str = "unknown",
        transport: str = "unknown",
        decision: str = "ALLOW",
        taint_state: str = "CLEAN",
        sandbox: str = "off",
        reason_code: str = "POLICY_ALLOW",
        schema_drift: bool = False,
        duration_ms: float = 0.0,
        start_time_ns: int | None = None,
        end_time_ns: int | None = None,
        upstream_error: bool = False,
        record_decision_metric: bool = True,
    ) -> None:
        if self._shutdown_done:
            return
        safe_method = _sanitize_mcp_method(method)
        safe_server = sanitize_telemetry_label(server, default="unknown")
        metric_server = self._bounded_server_label(safe_server)
        safe_transport = _bounded_enum(transport, _VALID_TRANSPORTS, "unknown")
        safe_decision = _bounded_enum(decision, _VALID_DECISIONS, "ERROR")
        safe_taint = _bounded_enum(taint_state, _VALID_TAINT_STATES, "CLEAN")
        safe_sandbox = _bounded_enum(sandbox, _VALID_SANDBOXES, "off")
        raw_reason_code = sanitize_telemetry_label(
            reason_code, default="UNSPECIFIED", max_length=64
        )
        safe_reason_code = (
            raw_reason_code
            if _SAFE_REASON_CODE_RE.match(raw_reason_code)
            else "UNSPECIFIED"
        )
        safe_drift = bool(schema_drift)
        if start_time_ns is not None and end_time_ns is not None:
            end_time_ns = max(end_time_ns, start_time_ns)

        attributes: dict[str, str | bool] = {
            "mcp.method": safe_method,
            "intentguard.server": safe_server,
            "intentguard.transport": safe_transport,
            "intentguard.decision": safe_decision,
            "intentguard.taint_state": safe_taint,
            "intentguard.sandbox": safe_sandbox,
            "intentguard.reason_code": safe_reason_code,
            "intentguard.schema_drift": safe_drift,
        }
        if tool_name is not None and str(tool_name).strip():
            attributes["mcp.tool"] = sanitize_telemetry_label(
                tool_name, default="unknown"
            )

        try:
            start_kwargs: dict[str, object] = {"attributes": attributes}
            if start_time_ns is not None:
                start_kwargs["start_time"] = start_time_ns
            span = self._tracer.start_span("intentguard.intercept", **start_kwargs)  # type: ignore[attr-defined]
            try:
                if upstream_error or safe_decision in _ERROR_DECISIONS:
                    span.set_status(
                        self._status_cls(
                            self._status_code.ERROR, safe_reason_code  # type: ignore[attr-defined]
                        )
                    )
                else:
                    span.set_status(
                        self._status_cls(self._status_code.OK)  # type: ignore[attr-defined]
                    )
            finally:
                if end_time_ns is not None:
                    span.end(end_time=end_time_ns)
                else:
                    span.end()
        except Exception:
            pass

        try:
            if record_decision_metric:
                self._decisions_counter.add(
                    1,
                    {
                        "decision": safe_decision,
                        "transport": safe_transport,
                        "server": metric_server,
                        "taint_state": safe_taint,
                    },
                )
        except Exception:
            pass

        try:
            safe_duration = (
                float(duration_ms)
                if isinstance(duration_ms, (int, float))
                and not isinstance(duration_ms, bool)
                and math.isfinite(duration_ms)
                and duration_ms >= 0.0
                else 0.0
            )
            self._intercept_duration_hist.record(
                safe_duration,
                {
                    "decision": safe_decision,
                    "transport": safe_transport,
                },
            )
        except Exception:
            pass

    def record_canary_block(
        self,
        *,
        transport: str,
        server: str,
        taint_state: str,
    ) -> None:
        if self._shutdown_done:
            return
        safe_transport = _bounded_enum(transport, _VALID_TRANSPORTS, "unknown")
        metric_server = self._bounded_server_label(server)
        safe_taint = _bounded_enum(taint_state, _VALID_TAINT_STATES, "SECRET_TAINT")
        try:
            self._canary_blocks_counter.add(
                1,
                {
                    "transport": safe_transport,
                    "server": metric_server,
                    "taint_state": safe_taint,
                },
            )
        except Exception:
            pass

    def record_hitl_decision(
        self,
        *,
        decision: str,
        transport: str,
        source: str = "interceptor",
    ) -> None:
        if self._shutdown_done:
            return
        safe_decision = _bounded_enum(decision, _VALID_HITL_DECISIONS, "DENY")
        safe_transport = _bounded_enum(transport, _VALID_TRANSPORTS, "unknown")
        safe_source = _bounded_enum(source, _VALID_HITL_SOURCES, "interceptor")
        try:
            self._hitl_decisions_counter.add(
                1,
                {
                    "decision": safe_decision,
                    "transport": safe_transport,
                    "source": safe_source,
                },
            )
        except Exception:
            pass

    def record_session_reset(
        self,
        *,
        actor: str = "dashboard",
        reset_all: bool = True,
    ) -> None:
        if self._shutdown_done:
            return
        safe_actor = _bounded_enum(actor, _VALID_RESET_ACTORS, "dashboard")
        safe_scope = "all" if reset_all else "session"
        try:
            self._session_resets_counter.add(
                1,
                {
                    "actor": safe_actor,
                    "scope": safe_scope,
                },
            )
        except Exception:
            pass

    def shutdown(self) -> None:
        with self._shutdown_lock:
            if self._shutdown_done:
                return
            self._shutdown_done = True

        timeout_ms = self.config.shutdown_timeout_ms
        for provider in (self._tracer_provider, self._meter_provider):
            if provider is None:
                continue
            force_flush = getattr(provider, "force_flush", None)
            if callable(force_flush):
                try:
                    force_flush(timeout_millis=timeout_ms)
                except TypeError:
                    try:
                        force_flush()
                    except Exception:
                        pass
                except Exception:
                    pass
            shutdown_fn = getattr(provider, "shutdown", None)
            if callable(shutdown_fn):
                try:
                    shutdown_fn(timeout_millis=timeout_ms)
                except TypeError:
                    try:
                        shutdown_fn()
                    except Exception:
                        pass
                except Exception:
                    pass


def create_telemetry_recorder(
    config: TelemetryConfig | None = None,
) -> TelemetryRecorder:
    """Return NOOP_TELEMETRY when disabled, or a configured OTelTelemetryRecorder."""
    if config is None or not config.enabled:
        return NOOP_TELEMETRY
    return OTelTelemetryRecorder(config)


def build_telemetry_recorder(
    *,
    enabled: bool = False,
    endpoint: str | None = None,
    service_name: str | None = None,
) -> TelemetryRecorder:
    """Construct a TelemetryConfig and return the corresponding recorder."""
    config = TelemetryConfig(
        enabled=enabled,
        endpoint=endpoint,
        service_name=service_name,
    )
    return create_telemetry_recorder(config)
