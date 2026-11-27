"""Terminal approval that never reads from or writes to protocol stdout."""

from __future__ import annotations

import asyncio
import os
import sys
from typing import TextIO

from intentguard.engine.state import TaintStateMachine


class TtyPrompt:
    def _open_console(self) -> tuple[TextIO, TextIO]:
        if os.name == "nt":
            input_stream = open("CONIN$", "r", encoding="utf-8")
            try:
                output_stream = open("CONOUT$", "w", encoding="utf-8")
            except OSError:
                input_stream.close()
                raise
            return input_stream, output_stream
        terminal = open("/dev/tty", "r+", encoding="utf-8")
        return terminal, terminal

    def _ask(self, reason: str) -> bool:
        try:
            input_stream, output_stream = self._open_console()
        except OSError:
            sys.stderr.write(
                f"Approval required: {reason}\n"
                "No interactive terminal is available; request denied.\n"
            )
            sys.stderr.flush()
            return False

        close_output = output_stream is not input_stream
        try:
            output_stream.write(f"IntentGuard approval required: {reason}\nAllow? [y/N] ")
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
        approved = await asyncio.to_thread(self._ask, reason)
        if approved:
            state.declassify(scope, user_approved=True)
        return approved
