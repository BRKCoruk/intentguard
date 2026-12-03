"""Terminal approval that never reads from or writes to protocol stdout."""

from __future__ import annotations

import asyncio
import os
import re
import sys
from pathlib import Path
from typing import TextIO

from intentguard.engine.state import TaintStateMachine

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences and ASCII control characters for safe TTY display."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return _CONTROL_CHARS_RE.sub(" ", cleaned).strip()


class TtyPrompt:
    def __init__(self, *, timeout_seconds: float = 60.0) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be greater than zero.")
        self.timeout_seconds = timeout_seconds
        self._lock = asyncio.Lock()

    def _open_console(self) -> tuple[TextIO, TextIO]:
        if os.name == "nt":
            if not getattr(sys.stderr, "isatty", lambda: False)():
                raise OSError("No interactive console attached on Windows.")
            input_stream = Path("CONIN$").open(encoding="utf-8")  # noqa: SIM115
            try:
                if not input_stream.isatty():
                    raise OSError("Windows console input is not interactive.")
                output_stream = Path("CONOUT$").open("w", encoding="utf-8")  # noqa: SIM115
            except OSError:
                input_stream.close()
                raise
            return input_stream, output_stream
        terminal = Path("/dev/tty").open("r+", encoding="utf-8")  # noqa: SIM115
        return terminal, terminal

    def _ask(self, reason: str) -> bool:
        safe_reason = sanitize_terminal_text(reason)
        try:
            input_stream, output_stream = self._open_console()
        except OSError:
            sys.stderr.write(
                f"Approval required: {safe_reason}\n"
                "No interactive terminal is available; request denied.\n"
            )
            sys.stderr.flush()
            return False

        close_output = output_stream is not input_stream
        try:
            output_stream.write(
                f"IntentGuard approval required: {safe_reason}\nApprove once? [y/N] "
            )
            output_stream.flush()
            answer = input_stream.readline()
            return answer.strip().lower() in {"y", "yes"}
        finally:
            input_stream.close()
            if close_output:
                output_stream.close()

    async def confirm(
        self,
        reason: str,
        scope: str,
        state: TaintStateMachine,
    ) -> bool:
        async with self._lock:
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(self._ask, reason),
                    timeout=self.timeout_seconds,
                )
            except TimeoutError:
                sys.stderr.write(
                    "\nIntentGuard TTY approval timed out; request denied.\n"
                )
                sys.stderr.flush()
                return False
