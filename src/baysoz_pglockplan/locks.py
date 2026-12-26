"""PostgreSQL table- and row-level lock conflict model and queue simulation.

Implements the conflict matrix documented in the PostgreSQL 17/18
"Explicit Locking" chapter and the lock-queue fairness semantics that cause
head-of-line blocking during online schema changes.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from itertools import combinations

from .model import ActiveSession, LockMode, QueueEvent

MODES: tuple[LockMode, ...] = tuple(LockMode)

CONFLICTS: frozenset[tuple[LockMode, LockMode]] = frozenset(
    {
        (LockMode.ACCESS_SHARE, LockMode.ACCESS_EXCLUSIVE),
        (LockMode.ROW_SHARE, LockMode.EXCLUSIVE),
        (LockMode.ROW_SHARE, LockMode.ACCESS_EXCLUSIVE),
        (LockMode.ROW_EXCLUSIVE, LockMode.SHARE),
        (LockMode.ROW_EXCLUSIVE, LockMode.SHARE_ROW_EXCLUSIVE),
        (LockMode.ROW_EXCLUSIVE, LockMode.EXCLUSIVE),
        (LockMode.ROW_EXCLUSIVE, LockMode.ACCESS_EXCLUSIVE),
        (LockMode.SHARE_UPDATE_EXCLUSIVE, LockMode.SHARE_UPDATE_EXCLUSIVE),
        (LockMode.SHARE_UPDATE_EXCLUSIVE, LockMode.SHARE),
        (LockMode.SHARE_UPDATE_EXCLUSIVE, LockMode.SHARE_ROW_EXCLUSIVE),
        (LockMode.SHARE_UPDATE_EXCLUSIVE, LockMode.EXCLUSIVE),
        (LockMode.SHARE_UPDATE_EXCLUSIVE, LockMode.ACCESS_EXCLUSIVE),
        (LockMode.SHARE, LockMode.SHARE_ROW_EXCLUSIVE),
        (LockMode.SHARE, LockMode.EXCLUSIVE),
        (LockMode.SHARE, LockMode.ACCESS_EXCLUSIVE),
        (LockMode.SHARE_ROW_EXCLUSIVE, LockMode.SHARE_ROW_EXCLUSIVE),
        (LockMode.SHARE_ROW_EXCLUSIVE, LockMode.EXCLUSIVE),
        (LockMode.SHARE_ROW_EXCLUSIVE, LockMode.ACCESS_EXCLUSIVE),
        (LockMode.EXCLUSIVE, LockMode.EXCLUSIVE),
        (LockMode.EXCLUSIVE, LockMode.ACCESS_EXCLUSIVE),
        (LockMode.ACCESS_EXCLUSIVE, LockMode.ACCESS_EXCLUSIVE),
    }
)
_CONFLICT_SET: frozenset[tuple[LockMode, LockMode]] = CONFLICTS | {
    (b, a) for a, b in CONFLICTS
}

ROW_LOCK_MODES: tuple[str, ...] = (
    "FOR KEY SHARE",
    "FOR SHARE",
    "FOR NO KEY UPDATE",
    "FOR UPDATE",
)
ROW_CONFLICTS: frozenset[tuple[str, str]] = frozenset(
    {
        ("FOR KEY SHARE", "FOR UPDATE"),
        ("FOR SHARE", "FOR NO KEY UPDATE"),
        ("FOR SHARE", "FOR UPDATE"),
        ("FOR NO KEY UPDATE", "FOR NO KEY UPDATE"),
        ("FOR NO KEY UPDATE", "FOR UPDATE"),
        ("FOR UPDATE", "FOR UPDATE"),
    }
)


def parse_lock_mode(raw: str | None) -> LockMode | None:
    if not raw:
        return None
    key = " ".join(raw.strip().upper().split())
    alias = {
        "ACCESS SHARE": "ACCESS_SHARE",
        "AS": "ACCESS_SHARE",
        "ROW SHARE": "ROW_SHARE",
        "RS": "ROW_SHARE",
        "ROW EXCLUSIVE": "ROW_EXCLUSIVE",
        "RE": "ROW_EXCLUSIVE",
        "SHARE UPDATE EXCLUSIVE": "SHARE_UPDATE_EXCLUSIVE",
        "SUE": "SHARE_UPDATE_EXCLUSIVE",
        "SHARE": "SHARE",
        "S": "SHARE",
        "SHARE ROW EXCLUSIVE": "SHARE_ROW_EXCLUSIVE",
        "SRE": "SHARE_ROW_EXCLUSIVE",
        "EXCLUSIVE": "EXCLUSIVE",
        "E": "EXCLUSIVE",
        "ACCESS EXCLUSIVE": "ACCESS_EXCLUSIVE",
        "AE": "ACCESS_EXCLUSIVE",
        "ACCESS_EXCLUSIVE": "ACCESS_EXCLUSIVE",
    }
    name = alias.get(key)
    if name is None:
        return None
    return LockMode[name]


def _mode_or_strongest(raw: str | None) -> LockMode:
    parsed = parse_lock_mode(raw)
    return parsed if parsed is not None else LockMode.ACCESS_EXCLUSIVE


def conflicts(requested: LockMode, held: LockMode) -> bool:
    return (requested, held) in _CONFLICT_SET


def row_conflicts(requested: str, held: str) -> bool:
    pair = (requested.upper(), held.upper())
    return pair in ROW_CONFLICTS or (pair[1], pair[0]) in ROW_CONFLICTS


def explain_conflicts(mode: LockMode) -> list[str]:
    return [h.label for h in MODES if conflicts(mode, h)]


def wait_for_graph(sessions: tuple[ActiveSession, ...]) -> dict[str, tuple[str, ...]]:
    by_id = {s.session_id: s for s in sessions}
    return {
        s.session_id: (
            (s.waiting_for,) if s.waiting_for and s.waiting_for in by_id else ()
        )
        for s in sessions
    }


def find_cycles(graph: dict[str, tuple[str, ...]]) -> list[tuple[str, ...]]:
    cycles: list[tuple[str, ...]] = []
    seen: set[tuple[str, ...]] = set()
    for start in sorted(graph):
        stack: list[tuple[str, tuple[str, ...]]] = [(start, ())]
        while stack:
            node, path = stack.pop()
            if node in path:
                cycle = path[path.index(node) :] + (node,)
                key = tuple(sorted(cycle[:-1]))
                if key not in seen:
                    seen.add(key)
                    cycles.append(cycle)
                continue
            if len(path) > len(graph):
                continue
            for nxt in graph.get(node, ()):
                stack.append((nxt, path + (node,)))
    return cycles


def simulate_queue(
    sessions: tuple[ActiveSession, ...],
    relation: str,
    requested: LockMode,
    lock_timeout_ms: int,
    elapsed_before_s: float = 0.0,
) -> tuple[QueueEvent, tuple[str, ...]]:
    """Simulate one lock request against an offline snapshot of active sessions.

    Returns the queue event and the tuple of session IDs that conflict with the
    requested mode. A queued waiter holding a *stronger* mode than the request
    contributes cascading head-of-line blocking, matching PostgreSQL's FIFO
    lock queue (only conflicting waiters block newer requests, but a granted
    lock request must also wait behind pre-existing conflicting waiters).
    """
    relevant = [
        s
        for s in sessions
        if s.relation is None or s.relation.lower() == relation.lower()
    ]
    blockers = tuple(
        sorted(
            s.session_id
            for s in relevant
            if s.wait_mode is None
            and s.lock_mode is not None
            and conflicts(requested, _mode_or_strongest(s.lock_mode))
        )
    )
    queued_conflicts = tuple(
        sorted(
            s.session_id
            for s in relevant
            if s.wait_mode is not None
            and conflicts(requested, _mode_or_strongest(s.wait_mode))
        )
    )
    blocking_ids = set(blockers + queued_conflicts)
    max_age = max(
        (s.age_seconds for s in relevant if s.session_id in blocking_ids), default=0.0
    )
    wait_s = max(elapsed_before_s, max_age)
    unbounded = lock_timeout_ms <= 0
    granted = not blockers and not queued_conflicts
    timed_out = (not granted) and (not unbounded) and wait_s * 1000 > lock_timeout_ms
    holders = [s for s in relevant if s.wait_mode is None and s.lock_mode is not None]
    holders_conflict = any(
        conflicts(requested, _mode_or_strongest(h.lock_mode)) for h in holders
    )
    cascaded = () if holders_conflict else queued_conflicts
    if granted:
        reason = "lock granted immediately; no conflicting holders or queued waiters"
    elif timed_out:
        reason = (
            f"lock_timeout={lock_timeout_ms}ms exceeded after {wait_s:.1f}s "
            f"waiting behind {', '.join(blockers + queued_conflicts)}"
        )
    elif unbounded:
        reason = (
            "no bounded lock_timeout; request may wait indefinitely behind "
            + ", ".join(blockers + queued_conflicts)
        )
    else:
        reason = (
            f"wait {wait_s:.1f}s within lock_timeout={lock_timeout_ms}ms behind "
            + ", ".join(blockers + queued_conflicts)
        )
    event = QueueEvent(
        statement_line=f"{requested.label} on {relation}",
        relation=relation,
        requested_mode=requested.label,
        wait_seconds=round(wait_s, 3),
        granted=granted,
        blocking_sessions=blockers + queued_conflicts,
        cascaded_waiters=cascaded,
        reason=reason,
    )
    return event, blockers + queued_conflicts


def lock_mode_pairs() -> list[tuple[LockMode, LockMode]]:
    return [pair for pair in combinations(MODES, 2) if conflicts(*pair)]
