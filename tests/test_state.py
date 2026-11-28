import pytest

from intentguard.engine.state import TaintState, TaintStateMachine


def test_taint_transitions_are_monotonic_and_scope_isolated() -> None:
    state = TaintStateMachine()
    state.mark_untrusted("session-a")
    state.mark_secret("session-a")
    state.mark_untrusted("session-a")

    assert state.get_state("session-a") == TaintState.SECRET_TAINT
    assert state.get_state("session-b") == TaintState.CLEAN


def test_declassify_requires_approval_and_only_clears_untrusted_scope() -> None:
    state = TaintStateMachine()
    state.mark_secret("session-a")
    state.mark_untrusted("session-b")

    with pytest.raises(PermissionError):
        state.declassify("session-a", user_approved=False)

    with pytest.raises(PermissionError, match="SECRET_TAINT"):
        state.declassify("session-a", user_approved=True)

    assert state.get_state("session-a") == TaintState.SECRET_TAINT
    assert state.get_state("session-b") == TaintState.UNTRUSTED_INPUT

    state.declassify("session-b", user_approved=True)
    assert state.get_state("session-b") == TaintState.CLEAN
