"""Local, zero-dependency desktop notifications for pending HITL approvals."""

from __future__ import annotations

import asyncio
import contextlib
import os
import shutil
import subprocess
import sys
from collections.abc import Callable

from intentguard.hitl.tty_prompt import sanitize_terminal_text

_MACOS_NOTIFY_SCRIPT = (
    "on run argv\n"
    "display notification (item 2 of argv) with title (item 1 of argv)\n"
    "end run"
)

_WINDOWS_NOTIFY_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "Add-Type -AssemblyName System.Windows.Forms;"
    "$n=New-Object System.Windows.Forms.NotifyIcon;"
    "$n.Icon=[System.Drawing.SystemIcons]::Shield;"
    "$n.BalloonTipTitle=$env:INTENTGUARD_NOTIFY_TITLE;"
    "$n.BalloonTipText=$env:INTENTGUARD_NOTIFY_BODY;"
    "$n.Visible=$true;"
    "$n.ShowBalloonTip(4000);"
    "Start-Sleep -Milliseconds 300;"
    "$n.Dispose()"
)


def notify_env_enabled() -> bool:
    """Return True if desktop notifications are enabled via INTENTGUARD_NOTIFY."""
    raw = os.environ.get("INTENTGUARD_NOTIFY", "").strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _truncate_text(value: str, max_len: int) -> str:
    cleaned = " ".join(sanitize_terminal_text(value).split())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max(0, max_len - 3)].rstrip() + "..."


def build_notification_command(
    title: str,
    body: str,
    *,
    urgency: str = "normal",
    platform: str | None = None,
    which: Callable[[str], str | None] | None = None,
) -> tuple[list[str], dict[str, str] | None] | None:
    """Build an injection-safe OS notification command and optional extra env."""
    active_platform = platform or sys.platform
    which_fn = which or shutil.which
    safe_title = _truncate_text(title, 120) or "IntentGuard"
    safe_body = _truncate_text(body, 280)
    safe_urgency = urgency if urgency in {"low", "normal", "critical"} else "normal"

    if active_platform.startswith("linux"):
        notify_bin = which_fn("notify-send")
        if notify_bin is None:
            return None
        return (
            [
                notify_bin,
                "--app-name=IntentGuard",
                f"--urgency={safe_urgency}",
                safe_title,
                safe_body,
            ],
            None,
        )

    if active_platform == "darwin":
        osa_bin = which_fn("osascript")
        if osa_bin is None:
            return None
        return (
            [osa_bin, "-e", _MACOS_NOTIFY_SCRIPT, safe_title, safe_body],
            None,
        )

    if active_platform == "win32":
        ps_bin = which_fn("powershell.exe") or which_fn("powershell")
        if ps_bin is None:
            return None
        return (
            [
                ps_bin,
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                _WINDOWS_NOTIFY_SCRIPT,
            ],
            {
                "INTENTGUARD_NOTIFY_TITLE": safe_title,
                "INTENTGUARD_NOTIFY_BODY": safe_body,
            },
        )

    return None


class DesktopNotifier:
    """Non-blocking, fail-open local desktop notifier for HITL approval prompts."""

    def __init__(self, *, enabled: bool = False, timeout_sec: float = 3.0) -> None:
        self.enabled = enabled
        self.timeout_sec = timeout_sec

    async def notify_approval(
        self,
        *,
        tool_name: str,
        risk_level: str,
        reason: str,
        dashboard_url: str,
    ) -> bool:
        """Emit a desktop notification for a pending HITL approval; never raises."""
        if not self.enabled:
            return False

        norm_risk = sanitize_terminal_text(risk_level).upper() or "MEDIUM"
        safe_tool = _truncate_text(tool_name, 60) or "tool"
        safe_reason = _truncate_text(reason, 160) or "Approval required."
        safe_url = _truncate_text(dashboard_url, 64)
        urgency = "critical" if norm_risk in {"CRITICAL", "HIGH"} else "normal"
        title = f"IntentGuard [{norm_risk}] Approval Required"
        body = f"{safe_tool}: {safe_reason} ({safe_url})"

        built = build_notification_command(title, body, urgency=urgency)
        if built is None:
            return False
        argv, extra_env = built
        env = None
        if extra_env is not None:
            env = dict(os.environ)
            env.update(extra_env)

        proc: asyncio.subprocess.Process | None = None
        try:
            kwargs: dict[str, object] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
                "env": env,
            }
            if sys.platform == "win32":
                kwargs["creationflags"] = vars(subprocess).get("CREATE_NO_WINDOW", 0)
            proc = await asyncio.create_subprocess_exec(
                argv[0],
                *argv[1:],
                **kwargs,  # type: ignore[arg-type]
            )
            await asyncio.wait_for(proc.wait(), timeout=self.timeout_sec)
            return proc.returncode == 0
        except (OSError, TimeoutError):
            if proc is not None and proc.returncode is None:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, TimeoutError):
                    await asyncio.wait_for(proc.wait(), timeout=1.0)
            return False
