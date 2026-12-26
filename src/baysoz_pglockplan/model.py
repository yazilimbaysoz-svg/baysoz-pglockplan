"""Core data models for baysoz-pglockplan.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class LockMode(IntEnum):
    """PostgreSQL table-level lock modes in increasing strength order."""

    ACCESS_SHARE = 0
    ROW_SHARE = 1
    ROW_EXCLUSIVE = 2
    SHARE_UPDATE_EXCLUSIVE = 3
    SHARE = 4
    SHARE_ROW_EXCLUSIVE = 5
    EXCLUSIVE = 6
    ACCESS_EXCLUSIVE = 7

    @property
    def label(self) -> str:
        return self.name.replace("_", " ")


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()


PHASE_ORDER: tuple[str, ...] = (
    "preamble",
    "expand",
    "backfill",
    "validate",
    "cutover",
    "contract",
)


@dataclass(frozen=True, slots=True)
class Span:
    file: str
    line: int
    column: int
    end_line: int
    end_column: int


@dataclass(frozen=True, slots=True)
class Token:
    kind: str
    value: str
    upper: str
    span: Span


@dataclass(frozen=True, slots=True)
class Directive:
    name: str
    value: str
    span: Span


@dataclass(slots=True)
class Statement:
    text: str
    span: Span
    tokens: tuple[Token, ...]
    directives: tuple[Directive, ...]
    transaction_control: str | None = None
    set_name: str | None = None
    set_value: str | None = None
    command: str = "UNKNOWN"
    kind: str = "unknown"
    objects: tuple[str, ...] = ()
    table: str | None = None
    index: str | None = None
    constraint: str | None = None
    concurrently: bool = False
    if_not_exists: bool = False
    not_valid: bool = False
    validate_constraint: bool = False
    lock_mode: LockMode | None = None
    rewrite: bool = False
    volatile_default: bool = False
    destructive: bool = False
    non_transactional: bool = False
    subcommand: str | None = None
    verification_query: str | None = None


@dataclass(frozen=True, slots=True)
class MigrationFile:
    name: str
    statements: tuple[Statement, ...]


@dataclass(frozen=True, slots=True)
class TableCatalog:
    name: str
    rows: int = 0
    size_bytes: int = 0
    indexes: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    constraints: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    columns: dict[str, str] = field(default_factory=dict)
    partitions: int = 0


@dataclass(frozen=True, slots=True)
class ActiveSession:
    session_id: str
    held_modes: tuple[str, ...] = ()
    lock_mode: str = "ACCESS SHARE"
    relation: str | None = None
    age_seconds: float = 0.0
    idle_in_transaction: bool = False
    wait_mode: str | None = None
    waiting_for: str | None = None
    statement: str | None = None


@dataclass(frozen=True, slots=True)
class CatalogSnapshot:
    tables: dict[str, TableCatalog] = field(default_factory=dict)
    sessions: tuple[ActiveSession, ...] = field(default_factory=tuple)
    settings: dict[str, str] = field(default_factory=dict)
    default_lock_timeout_ms: int = 0
    default_statement_timeout_ms: int = 0
    idle_in_transaction_limit_s: float = 30.0
    concurrent_index_build_rows_per_second: float = 250_000.0
    rewrite_rows_per_second: float = 80_000.0

    def table(self, name: str) -> TableCatalog | None:
        return self.tables.get(name) or self.tables.get(name.lower())


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    title: str
    severity: Severity
    message: str
    span: Span
    remediation: str
    witness: dict[str, Any] = field(default_factory=dict)
    fingerprints: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PlanStep:
    phase: str
    order: int
    file: str
    line: int
    statement: str
    lock_mode: str | None
    hold_estimate_s: float | None
    verification_sql: str | None = None
    rationale: str = ""


@dataclass(frozen=True, slots=True)
class QueueEvent:
    statement_line: str
    relation: str
    requested_mode: str
    wait_seconds: float
    granted: bool
    blocking_sessions: tuple[str, ...]
    cascaded_waiters: tuple[str, ...]
    reason: str


@dataclass(frozen=True, slots=True)
class Analysis:
    project: str
    files: tuple[MigrationFile, ...]
    findings: tuple[Finding, ...]
    steps: tuple[PlanStep, ...]
    queue_events: tuple[QueueEvent, ...]
    state_summary: dict[str, Any]

    @property
    def risk_score(self) -> int:
        weights = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 3,
            Severity.HIGH: 7,
            Severity.CRITICAL: 15,
        }
        return sum(weights[f.severity] for f in self.findings)

    @property
    def verdict(self) -> str:
        if any(f.severity == Severity.CRITICAL for f in self.findings):
            return "BLOCK"
        if any(f.severity == Severity.HIGH for f in self.findings):
            return "BLOCK"
        if any(f.severity == Severity.MEDIUM for f in self.findings):
            return "REVIEW"
        return "PASS"
