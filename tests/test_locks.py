"""PostgreSQL lock conflict matrix and queue simulation tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from baysoz_pglockplan.locks import (
    MODES,
    conflicts,
    find_cycles,
    lock_mode_pairs,
    parse_lock_mode,
    row_conflicts,
    simulate_queue,
    wait_for_graph,
)
from baysoz_pglockplan.model import ActiveSession, LockMode

REFERENCE_MATRIX: dict[LockMode, set[LockMode]] = {
    LockMode.ACCESS_SHARE: {LockMode.ACCESS_EXCLUSIVE},
    LockMode.ROW_SHARE: {LockMode.EXCLUSIVE, LockMode.ACCESS_EXCLUSIVE},
    LockMode.ROW_EXCLUSIVE: {
        LockMode.SHARE,
        LockMode.SHARE_ROW_EXCLUSIVE,
        LockMode.EXCLUSIVE,
        LockMode.ACCESS_EXCLUSIVE,
    },
    LockMode.SHARE_UPDATE_EXCLUSIVE: {
        LockMode.SHARE_UPDATE_EXCLUSIVE,
        LockMode.SHARE,
        LockMode.SHARE_ROW_EXCLUSIVE,
        LockMode.EXCLUSIVE,
        LockMode.ACCESS_EXCLUSIVE,
    },
    LockMode.SHARE: {
        LockMode.ROW_EXCLUSIVE,
        LockMode.SHARE_UPDATE_EXCLUSIVE,
        LockMode.SHARE_ROW_EXCLUSIVE,
        LockMode.EXCLUSIVE,
        LockMode.ACCESS_EXCLUSIVE,
    },
    LockMode.SHARE_ROW_EXCLUSIVE: {
        LockMode.ROW_EXCLUSIVE,
        LockMode.SHARE_UPDATE_EXCLUSIVE,
        LockMode.SHARE,
        LockMode.SHARE_ROW_EXCLUSIVE,
        LockMode.EXCLUSIVE,
        LockMode.ACCESS_EXCLUSIVE,
    },
    LockMode.EXCLUSIVE: {
        LockMode.ROW_SHARE,
        LockMode.ROW_EXCLUSIVE,
        LockMode.SHARE_UPDATE_EXCLUSIVE,
        LockMode.SHARE,
        LockMode.SHARE_ROW_EXCLUSIVE,
        LockMode.EXCLUSIVE,
        LockMode.ACCESS_EXCLUSIVE,
    },
    LockMode.ACCESS_EXCLUSIVE: set(MODES),
}


def test_conflict_matrix_matches_postgresql_docs() -> None:
    for requested in MODES:
        for held in MODES:
            assert conflicts(requested, held) == (held in REFERENCE_MATRIX[requested])


def test_conflict_matrix_is_symmetric_and_complete() -> None:
    assert len(lock_mode_pairs()) == 17
    assert sum(len(v) for v in REFERENCE_MATRIX.values()) == 38
    for a in MODES:
        for b in MODES:
            assert conflicts(a, b) == conflicts(b, a)


def test_self_conflicts_for_strong_modes() -> None:
    assert conflicts(LockMode.ACCESS_EXCLUSIVE, LockMode.ACCESS_EXCLUSIVE)
    assert conflicts(LockMode.EXCLUSIVE, LockMode.EXCLUSIVE)
    assert conflicts(LockMode.SHARE_ROW_EXCLUSIVE, LockMode.SHARE_ROW_EXCLUSIVE)
    assert conflicts(LockMode.SHARE_UPDATE_EXCLUSIVE, LockMode.SHARE_UPDATE_EXCLUSIVE)
    assert not conflicts(LockMode.SHARE, LockMode.SHARE)
    assert not conflicts(LockMode.ROW_EXCLUSIVE, LockMode.ROW_EXCLUSIVE)


def test_parse_lock_mode_aliases_and_invalid() -> None:
    assert parse_lock_mode("access exclusive") == LockMode.ACCESS_EXCLUSIVE
    assert parse_lock_mode("SUE") == LockMode.SHARE_UPDATE_EXCLUSIVE
    assert parse_lock_mode("share row exclusive") == LockMode.SHARE_ROW_EXCLUSIVE
    assert parse_lock_mode("BOGUS") is None
    assert parse_lock_mode(None) is None


def test_row_level_lock_conflicts() -> None:
    assert row_conflicts("FOR KEY SHARE", "FOR UPDATE")
    assert not row_conflicts("FOR KEY SHARE", "FOR NO KEY UPDATE")
    assert row_conflicts("FOR SHARE", "FOR NO KEY UPDATE")
    assert row_conflicts("FOR UPDATE", "FOR UPDATE")
    assert not row_conflicts("FOR SHARE", "FOR KEY SHARE")


def test_simulate_queue_grants_compatible_concurrent_index() -> None:
    sessions = (
        ActiveSession("writer-1", lock_mode="ROW EXCLUSIVE", relation="public.t", age_seconds=120),
    )
    event, blockers = simulate_queue(sessions, "public.t", LockMode.SHARE_UPDATE_EXCLUSIVE, 2000)
    assert event.granted
    assert blockers == ()
    assert event.wait_seconds == 0.0


def test_simulate_queue_timeout_vs_bounded_wait() -> None:
    sessions = (
        ActiveSession("etl-1", lock_mode="ACCESS EXCLUSIVE", relation="public.t", age_seconds=10),
    )
    event, blockers = simulate_queue(sessions, "public.t", LockMode.ACCESS_SHARE, 2000)
    assert not event.granted
    assert blockers == ("etl-1",)
    assert "lock_timeout=2000ms exceeded" in event.reason
    event_ok, _ = simulate_queue(sessions, "public.t", LockMode.ACCESS_SHARE, 30_000)
    assert not event_ok.granted
    assert "within lock_timeout" in event_ok.reason


def test_simulate_queue_cascading_waiter() -> None:
    sessions = (
        ActiveSession("holder", lock_mode="ACCESS SHARE", relation="public.t", age_seconds=3),
        ActiveSession(
            "queued-ae",
            lock_mode="ACCESS SHARE",
            wait_mode="ACCESS EXCLUSIVE",
            relation="public.t",
            age_seconds=3,
        ),
    )
    event, blockers = simulate_queue(sessions, "public.t", LockMode.ACCESS_SHARE, 2000)
    assert not event.granted
    assert "queued-ae" in blockers
    assert "queued-ae" in event.cascaded_waiters


def test_wait_for_graph_deadlock_cycles() -> None:
    sessions = (
        ActiveSession("s1", waiting_for="s2"),
        ActiveSession("s2", waiting_for="s3"),
        ActiveSession("s3", waiting_for="s1"),
    )
    graph = wait_for_graph(sessions)
    cycles = find_cycles(graph)
    assert len(cycles) == 1
    assert set(cycles[0]) == {"s1", "s2", "s3"}
    assert find_cycles(wait_for_graph((ActiveSession("solo", waiting_for="solo"),))) == [
        ("solo", "solo")
    ]
