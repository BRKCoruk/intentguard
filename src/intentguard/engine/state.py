"""Scope-isolated monotonic taint state machine."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class TaintState(IntEnum):
    CLEAN = 0
    UNTRUSTED_INPUT = 1
    SECRET_TAINT = 2


@dataclass(frozen=True)
class StateSnapshot:
    scope: str
    state: TaintState
    reasons: tuple[str, ...]


class TaintStateMachine:
    def __init__(self) -> None:
        self._states: dict[str, TaintState] = {}
        self._reasons: dict[str, list[str]] = {}

    def get_state(self, scope: str) -> TaintState:
        return self._states.get(scope, TaintState.CLEAN)

    def snapshot(self, scope: str) -> StateSnapshot:
        return StateSnapshot(scope, self.get_state(scope), tuple(self._reasons.get(scope, ())))

    def mark_untrusted(self, scope: str, reason: str = "Untrusted input received.") -> None:
        self._mark(scope, TaintState.UNTRUSTED_INPUT, reason)

    def mark_secret(self, scope: str, reason: str = "Sensitive content was read.") -> None:
        self._mark(scope, TaintState.SECRET_TAINT, reason)

    def _mark(self, scope: str, state: TaintState, reason: str) -> None:
        current = self.get_state(scope)
        self._states[scope] = max(current, state)
        self._reasons.setdefault(scope, []).append(reason)

    def declassify(self, scope: str, user_approved: bool) -> None:
        if not user_approved:
            raise PermissionError("User approval is required to declassify tainted state.")
        if self.get_state(scope) == TaintState.SECRET_TAINT:
            raise PermissionError("SECRET_TAINT sessions cannot be declassified.")
        self._states[scope] = TaintState.CLEAN
        self._reasons[scope] = ["Taint cleared with explicit user approval."]

    def reset_session(
        self,
        scope: str,
        reason: str = "Taint session reset by human operator.",
    ) -> TaintState:
        """Reset a scope back to CLEAN for an explicit human-only reset."""
        previous = self.get_state(scope)
        self._states[scope] = TaintState.CLEAN
        self._reasons[scope] = [reason]
        return previous
