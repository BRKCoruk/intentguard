"""Smoke tests for the deterministic benchmark and red-team security matrix."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmarks.security_matrix import run_security_matrix  # noqa: E402


def test_security_matrix_blocks_all_attacks_with_zero_false_positives() -> None:
    report = run_security_matrix()
    assert report["attacks_total"] >= 20
    assert report["attacks_blocked"] == report["attacks_total"]
    assert report["attack_block_rate_pct"] == 100.0
    assert report["benign_total"] >= 8
    assert report["benign_false_positives"] == 0
    assert report["false_positive_rate_pct"] == 0.0


def test_benchmark_runner_fast_mode_produces_valid_json_and_markdown() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "benchmarks" / "run_benchmarks.py"

    json_proc = subprocess.run(
        [sys.executable, str(script), "--fast", "--json"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert json_proc.returncode == 0, json_proc.stderr
    payload = json.loads(json_proc.stdout)
    assert payload["metadata"]["warmup"] == 5
    assert payload["metadata"]["iterations"] == 25
    assert len(payload["latency"]) >= 7
    for item in payload["latency"]:
        assert 0.0 < item["min_ms"] <= item["p50_ms"] <= item["p95_ms"] <= item["p99_ms"]
        assert item["req_per_sec"] > 0.0
    sec = payload["security_matrix"]
    assert sec["attacks_blocked"] == sec["attacks_total"]
    assert sec["benign_false_positives"] == 0

    md_proc = subprocess.run(
        [sys.executable, str(script), "--fast", "--markdown"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert md_proc.returncode == 0, md_proc.stderr
    assert "### Latency Benchmark" in md_proc.stdout
    assert "### Red-Team Detection Scorecard" in md_proc.stdout
    assert "| Benchmark | Layer | min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | req/sec |" in md_proc.stdout


def test_benchmark_runner_assert_strict_gate() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "benchmarks" / "run_benchmarks.py"

    strict_proc = subprocess.run(
        [sys.executable, str(script), "--suite", "security", "--assert-strict", "--json"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert strict_proc.returncode == 0, strict_proc.stderr
    payload = json.loads(strict_proc.stdout)
    sec = payload["security_matrix"]
    assert sec["attacks_blocked"] == sec["attacks_total"] >= 20
    assert sec["benign_false_positives"] == 0

    invalid_proc = subprocess.run(
        [sys.executable, str(script), "--suite", "latency", "--assert-strict"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert invalid_proc.returncode != 0
