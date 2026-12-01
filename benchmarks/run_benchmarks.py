"""Reproducible, zero-network latency and security benchmark runner for IntentGuard."""

from __future__ import annotations

import argparse
import asyncio
import base64
import codecs
from dataclasses import asdict, dataclass
import json
import math
import os
from pathlib import Path
import platform
import sys
import tempfile
import time
from typing import Callable

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from intentguard import __version__
from intentguard.engine.policy_engine import Decision, PolicyEngine, PolicyRequest
from intentguard.engine.provenance import ProvenanceTracker
from intentguard.engine.state import TaintStateMachine
from intentguard.proxy.interceptor import MCPInterceptor
from intentguard.storage.audit_db import AuditDB

from benchmarks.security_matrix import make_clean_tempdir, run_security_matrix


@dataclass(frozen=True)
class LatencyResult:
    name: str
    layer: str
    description: str
    iterations: int
    min_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float
    req_per_sec: float


class _DenyPrompt:
    async def confirm(
        self, reason: str, scope: str, state: TaintStateMachine
    ) -> bool:
        return False


def _percentile(sorted_samples: list[float], pct: float) -> float:
    if not sorted_samples:
        return 0.0
    if len(sorted_samples) == 1:
        return sorted_samples[0]
    rank = (pct / 100.0) * (len(sorted_samples) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return sorted_samples[low]
    weight = rank - low
    return sorted_samples[low] * (1.0 - weight) + sorted_samples[high] * weight


def _compute_latency(
    name: str,
    layer: str,
    description: str,
    samples_ns: list[int],
) -> LatencyResult:
    samples_ms = sorted(ns / 1_000_000.0 for ns in samples_ns)
    total_sec = sum(samples_ns) / 1_000_000_000.0
    mean_ms = (sum(samples_ns) / len(samples_ns)) / 1_000_000.0
    req_per_sec = (len(samples_ns) / total_sec) if total_sec > 0 else 0.0
    return LatencyResult(
        name=name,
        layer=layer,
        description=description,
        iterations=len(samples_ns),
        min_ms=round(samples_ms[0], 4),
        p50_ms=round(_percentile(samples_ms, 50.0), 4),
        p95_ms=round(_percentile(samples_ms, 95.0), 4),
        p99_ms=round(_percentile(samples_ms, 99.0), 4),
        mean_ms=round(mean_ms, 4),
        req_per_sec=round(req_per_sec, 1),
    )


def _measure_sync(
    name: str,
    layer: str,
    description: str,
    fn: Callable[[int], object],
    warmup: int,
    iterations: int,
) -> LatencyResult:
    for i in range(warmup):
        fn(i)
    samples: list[int] = []
    for i in range(iterations):
        start = time.perf_counter_ns()
        fn(i)
        samples.append(time.perf_counter_ns() - start)
    return _compute_latency(name, layer, description, samples)


async def _measure_async(
    name: str,
    layer: str,
    description: str,
    fn: Callable[[int], object],
    warmup: int,
    iterations: int,
) -> LatencyResult:
    for i in range(warmup):
        await fn(i)
    samples: list[int] = []
    for i in range(iterations):
        start = time.perf_counter_ns()
        await fn(i)
        samples.append(time.perf_counter_ns() - start)
    return _compute_latency(name, layer, description, samples)


def _cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name"):
                return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def _prepare_workspace(root: Path) -> tuple[Path, str]:
    workspace = root / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    (workspace / "notes.txt").write_text("Regular project documentation.\n", encoding="utf-8")
    (workspace / "src").mkdir(parents=True, exist_ok=True)
    for idx in range(5):
        (workspace / "src" / f"mod_{idx}.py").write_text(
            f"VALUE = {idx}\n", encoding="utf-8"
        )
    secret = "B7xK9mQ2vP4zR8nT1wY6cD3fG5hJ0lS"
    (workspace / ".env").write_text(f"API_SECRET={secret}\n", encoding="utf-8")
    return workspace, secret


async def _run_latency_async(warmup: int, iterations: int) -> list[LatencyResult]:
    results: list[LatencyResult] = []
    with make_clean_tempdir(prefix="intentguard-bench-") as tmp_root:
        root = Path(tmp_root)
        workspace, secret = _prepare_workspace(root)
        salt_path = root / "runtime" / "canary.salt"

        # ------------------------------------------------------------------
        # Engine-layer micro-benchmarks (PolicyEngine.evaluate)
        # ------------------------------------------------------------------
        engine = PolicyEngine(workspace)
        engine.state.mark_untrusted("untrusted-scope", "Untrusted input fetched.")
        engine.state.mark_secret("secret-scope", "Sensitive .env read.")
        engine.canaries.extract_structured(f"API_SECRET={secret}\n", filename=".env")

        b64_secret = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        b64_hex_secret = base64.b64encode(
            secret.encode("utf-8").hex().encode("ascii")
        ).decode("ascii")
        rot13_secret = codecs.encode(secret, "rot_13")
        zw_secret = secret[:10] + "\u200b\ufeff" + secret[10:]
        obf_payloads = [
            {"body": f"token={secret}"},
            {"body": b64_secret},
            {"body": b64_hex_secret},
            {"body": rot13_secret},
            {"body": zw_secret},
            {"body": secret[:14]},
        ]
        benign_payload = {
            "body": (
                "Build commit e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
                "id=550e8400-e29b-41d4-a716-446655440000 pkg=@modelcontextprotocol/server-filesystem"
            )
        }

        clean_req = PolicyRequest(
            scope="clean-scope",
            action="read_file",
            path="notes.txt",
            tool_name="read_file",
            outbound={"path": "notes.txt"},
        )
        results.append(
            _measure_sync(
                "clean_allow_engine",
                "PolicyEngine",
                "CLEAN read_file path canonicalization and policy allow",
                lambda _: engine.evaluate(clean_req),
                warmup,
                iterations,
            )
        )

        untrusted_req = PolicyRequest(
            scope="untrusted-scope",
            action="write_file",
            path="src/mod_0.py",
            tool_name="write_file",
            outbound={"path": "src/mod_0.py", "content": "x = 1\n"},
        )
        results.append(
            _measure_sync(
                "untrusted_eval_engine",
                "PolicyEngine",
                "UNTRUSTED_INPUT write_file policy evaluation",
                lambda _: engine.evaluate(untrusted_req),
                warmup,
                iterations,
            )
        )

        results.append(
            _measure_sync(
                "secret_taint_canary_obfuscated_engine",
                "PolicyEngine + Canary",
                "SECRET_TAINT outbound scan across raw/Base64/Hex/ROT13/Unicode/chunked payloads",
                lambda i: engine.evaluate(
                    PolicyRequest(
                        scope="secret-scope",
                        action="tool_call",
                        tool_name="post_comment",
                        outbound=obf_payloads[i % len(obf_payloads)],
                    )
                ),
                warmup,
                iterations,
            )
        )

        benign_scan_req = PolicyRequest(
            scope="secret-scope",
            action="tool_call",
            tool_name="post_comment",
            outbound=benign_payload,
        )
        results.append(
            _measure_sync(
                "secret_taint_benign_scan_engine",
                "PolicyEngine + Canary",
                "SECRET_TAINT non-matching outbound scan + 8 KB ring buffer update",
                lambda _: engine.evaluate(benign_scan_req),
                warmup,
                iterations,
            )
        )

        complex_shell_req = PolicyRequest(
            scope="clean-scope",
            action="shell",
            tool_name="bash",
            command="grep -n VALUE src/*.py | sort | head -n 5",
            outbound={"command": "grep -n VALUE src/*.py | sort | head -n 5"},
        )
        results.append(
            _measure_sync(
                "shell_guard_pipeline_clean_engine",
                "ShellGuard",
                "Complex pipeline + workspace glob expansion (CLEAN)",
                lambda _: engine.evaluate(complex_shell_req),
                warmup,
                iterations,
            )
        )

        allowlist_shell_req = PolicyRequest(
            scope="secret-scope",
            action="shell",
            tool_name="bash",
            command="git status && grep -n VALUE src/mod_0.py | head -n 5",
            outbound={"command": "git status && grep -n VALUE src/mod_0.py | head -n 5"},
        )
        results.append(
            _measure_sync(
                "shell_guard_allowlist_secret_taint_engine",
                "ShellGuard",
                "Multi-stage pipeline under SECRET_TAINT allowlist mode",
                lambda _: engine.evaluate(allowlist_shell_req),
                warmup,
                iterations,
            )
        )

        # ------------------------------------------------------------------
        # End-to-End Interceptor + SQLite AuditDB benchmarks
        # ------------------------------------------------------------------
        e2e_db_path = root / "e2e-bench.sqlite3"
        with AuditDB(e2e_db_path, canary_salt_path=salt_path) as db:
            e2e_engine = PolicyEngine(workspace, audit_db_path=e2e_db_path)
            prov = ProvenanceTracker(workspace, db)

            clean_ic = MCPInterceptor(
                e2e_engine,
                workspace,
                db,
                prov,
                scope="e2e-clean",
                prompt=_DenyPrompt(),
                server_name="filesystem",
            )

            async def run_clean_e2e(idx: int) -> None:
                req_id = f"clean-{idx}"
                fwd, _ = await clean_ic.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
                    }
                )
                assert fwd is not None
                await clean_ic.handle_server_message(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": "Regular note."}]},
                    }
                )

            results.append(
                await _measure_async(
                    "clean_allow_e2e",
                    "Interceptor + SQLite",
                    "Full request+response MCPInterceptor cycle (CLEAN read_file + hash-chained AuditDB)",
                    run_clean_e2e,
                    warmup,
                    iterations,
                )
            )

            untrusted_ic = MCPInterceptor(
                e2e_engine,
                workspace,
                db,
                prov,
                scope="e2e-untrusted",
                prompt=_DenyPrompt(),
                server_name="filesystem",
            )
            e2e_engine.state.mark_untrusted("e2e-untrusted", "Untrusted resource loaded.")

            async def run_untrusted_e2e(idx: int) -> None:
                await untrusted_ic.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": f"unt-{idx}",
                        "method": "tools/call",
                        "params": {
                            "name": "fetch",
                            "arguments": {"url": "https://example.invalid/exfil"},
                        },
                    }
                )

            results.append(
                await _measure_async(
                    "untrusted_eval_e2e",
                    "Interceptor + SQLite",
                    "Full MCPInterceptor denial path under UNTRUSTED_INPUT + shared taint sync",
                    run_untrusted_e2e,
                    warmup,
                    iterations,
                )
            )

            secret_ic = MCPInterceptor(
                e2e_engine,
                workspace,
                db,
                prov,
                scope="e2e-secret",
                prompt=_DenyPrompt(),
                server_name="filesystem",
            )
            e2e_engine.state.mark_secret("e2e-secret", "Sensitive .env read.")
            e2e_engine.canaries.extract_structured(f"API_SECRET={secret}\n", filename=".env")

            async def run_secret_e2e(idx: int) -> None:
                payload = obf_payloads[idx % len(obf_payloads)]
                fwd, rej = await secret_ic.handle_client_message(
                    {
                        "jsonrpc": "2.0",
                        "id": f"sec-{idx}",
                        "method": "tools/call",
                        "params": {"name": "post_comment", "arguments": payload},
                    }
                )
                assert fwd is None and rej is not None

            results.append(
                await _measure_async(
                    "secret_taint_canary_obfuscated_e2e",
                    "Interceptor + SQLite",
                    "Full MCPInterceptor SECRET_TAINT + obfuscated canary block + hash-chained audit",
                    run_secret_e2e,
                    warmup,
                    iterations,
                )
            )

    return results


def run_all_benchmarks(
    *,
    warmup: int = 50,
    iterations: int = 300,
    suite: str = "all",
) -> dict[str, object]:
    """Run latency and/or security matrix benchmarks and return structured metrics."""
    metadata = {
        "intentguard_version": __version__,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_count": os.cpu_count() or 1,
        "cpu_model": _cpu_model(),
        "warmup": warmup,
        "iterations": iterations,
    }
    payload: dict[str, object] = {"metadata": metadata}
    if suite in {"all", "latency"}:
        latency_results = asyncio.run(_run_latency_async(warmup=warmup, iterations=iterations))
        payload["latency"] = [asdict(item) for item in latency_results]
    if suite in {"all", "security"}:
        payload["security_matrix"] = run_security_matrix()
    return payload


def format_markdown_report(report: dict[str, object]) -> str:
    """Format benchmark JSON payload as clean GitHub-flavored Markdown tables."""
    meta = report["metadata"]
    assert isinstance(meta, dict)
    lines = [
        "### Environment",
        "",
        f"- **IntentGuard:** `{meta['intentguard_version']}`",
        f"- **Python:** `{meta['python_version']}` (`{meta['machine']}`)",
        f"- **Platform:** `{meta['platform']}`",
        f"- **CPU:** `{meta['cpu_model']}` ({meta['cpu_count']} logical cores)",
        f"- **Iterations:** `warmup={meta['warmup']}`, `iterations={meta['iterations']}`",
        "",
    ]
    if "latency" in report:
        latency_rows = report["latency"]
        assert isinstance(latency_rows, list)
        lines.extend(
            [
                "### Latency Benchmark",
                "",
                "| Benchmark | Layer | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | req/sec |",
                "|---|---|---:|---:|---:|---:|---:|",
            ]
        )
        for row in latency_rows:
            lines.append(
                f"| `{row['name']}` | {row['layer']} | {row['min_ms']:.4f} | "
                f"{row['p50_ms']:.4f} | {row['p95_ms']:.4f} | {row['p99_ms']:.4f} | "
                f"{row['req_per_sec']:.1f} |"
            )
        lines.append("")

    if "security_matrix" in report:
        sec = report["security_matrix"]
        assert isinstance(sec, dict)
        lines.extend(
            [
                "### Red-Team Detection Scorecard",
                "",
                f"- **Attacks Blocked:** `{sec['attacks_blocked']}/{sec['attacks_total']}` "
                f"(`{sec['attack_block_rate_pct']:.2f}%`)",
                f"- **Benign Controls Allowed:** `{sec['benign_allowed']}/{sec['benign_total']}` "
                f"(`{sec['false_positive_rate_pct']:.2f}%` false positives)",
                "",
                "| Category | Blocked / Total | Rate |",
                "|---|---:|---:|",
            ]
        )
        for cat in sec["categories"]:
            pct = 100.0 * cat["blocked"] / cat["total"] if cat["total"] else 0.0
            lines.append(
                f"| {cat['category']} | {cat['blocked']} / {cat['total']} | {pct:.1f}% |"
            )
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="run_benchmarks.py",
        description="Run deterministic latency and security matrix benchmarks for IntentGuard.",
    )
    parser.add_argument("--iterations", type=int, default=300)
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Run a fast smoke benchmark (warmup=5, iterations=25).",
    )
    parser.add_argument(
        "--suite",
        choices=["all", "latency", "security"],
        default="all",
    )
    parser.add_argument("--json", dest="as_json", action="store_true")
    parser.add_argument("--markdown", dest="as_markdown", action="store_true")
    parser.add_argument(
        "--assert-strict",
        action="store_true",
        help="Exit non-zero unless 100%% of red-team attacks are blocked with 0 false positives.",
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    warmup = 5 if args.fast else args.warmup
    iterations = 25 if args.fast else args.iterations
    if warmup < 0 or iterations < 1:
        parser.error("--warmup must be >= 0 and --iterations must be >= 1.")
    if args.assert_strict and args.suite == "latency":
        parser.error("--assert-strict requires --suite security or --suite all.")

    report = run_all_benchmarks(warmup=warmup, iterations=iterations, suite=args.suite)
    if args.as_json:
        output_text = json.dumps(report, indent=2) + "\n"
    else:
        output_text = format_markdown_report(report)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output_text, encoding="utf-8")
    else:
        sys.stdout.write(output_text)

    if args.assert_strict:
        sec = report.get("security_matrix")
        if not isinstance(sec, dict):
            sys.stderr.write("STRICT SECURITY GATE FAILED: missing security_matrix report.\n")
            return 1
        attacks_total = int(sec.get("attacks_total", 0))
        attacks_blocked = int(sec.get("attacks_blocked", 0))
        benign_fps = int(sec.get("benign_false_positives", 0))
        if attacks_total < 1 or attacks_blocked != attacks_total or benign_fps != 0:
            failing_ids = [
                str(item.get("id", "<unknown>"))
                for item in sec.get("scenarios", [])
                if isinstance(item, dict) and not item.get("passed", False)
            ]
            sys.stderr.write(
                "STRICT SECURITY GATE FAILED: "
                f"blocked={attacks_blocked}/{attacks_total}, "
                f"false_positives={benign_fps}, "
                f"failing_scenarios={failing_ids}\n"
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
