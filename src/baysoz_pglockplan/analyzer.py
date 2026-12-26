"""PostgreSQL migration analysis, lock-queue simulation, and release planner.

All conclusions are derived from the parsed statement stream, the documented
PostgreSQL lock conflict matrix, and an optional offline catalog snapshot.
No network calls, cluster connections, or speculative lock claims are made.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace

from .lexer import collect_directives, split_statements
from .locks import find_cycles, parse_lock_mode, simulate_queue, wait_for_graph
from .model import (
    PHASE_ORDER,
    Analysis,
    CatalogSnapshot,
    Finding,
    LockMode,
    MigrationFile,
    PlanStep,
    QueueEvent,
    Severity,
    Span,
    Statement,
)
from .parser import parse_statement

RULE_CATALOG: dict[str, tuple[str, Severity]] = {
    "PGP000": ("Invalid SQL input", Severity.CRITICAL),
    "PGP001": ("Blocking index build on existing table", Severity.HIGH),
    "PGP002": ("CREATE INDEX CONCURRENTLY inside transaction block", Severity.CRITICAL),
    "PGP003": ("IF NOT EXISTS masks an INVALID index", Severity.CRITICAL),
    "PGP004": ("Missing pg_index.indisvalid verification gate", Severity.HIGH),
    "PGP005": ("Table-rewriting column default", Severity.CRITICAL),
    "PGP006": ("Blocking SET NOT NULL table scan", Severity.HIGH),
    "PGP007": ("Blocking column type rewrite", Severity.CRITICAL),
    "PGP008": ("Blocking constraint addition without NOT VALID", Severity.HIGH),
    "PGP009": ("Constraint left UNVALIDATED", Severity.MEDIUM),
    "PGP010": ("Destructive schema change requires contract gate", Severity.CRITICAL),
    "PGP011": ("Missing bounded lock_timeout preamble", Severity.HIGH),
    "PGP012": ("Missing bounded statement_timeout preamble", Severity.MEDIUM),
    "PGP013": ("Idle-in-transaction lock amplification risk", Severity.HIGH),
    "PGP014": ("Lock-queue head-of-line blocking", Severity.CRITICAL),
    "PGP015": ("lock_timeout exceeded on migration lock", Severity.CRITICAL),
    "PGP016": ("Deadlock cycle in wait-for graph", Severity.CRITICAL),
    "PGP017": ("Non-transactional command inside transaction block", Severity.CRITICAL),
    "PGP018": ("Expand/contract phase-order or verification violation", Severity.HIGH),
    "PGP019": ("Unrecognized DDL with unknown lock profile", Severity.MEDIUM),
}

DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(ms|s|min|m|h)?\s*$", re.IGNORECASE)
VARCHAR_TYPE_RE = re.compile(
    r"^(?:CHARACTER\s+VARYING|VARCHAR)\s*(?:\(\s*(\d+|MAX)\s*\))?$", re.IGNORECASE
)
ALTER_TYPE_RE = re.compile(
    r"\b(?:SET\s+DATA\s+TYPE|TYPE)\s+((?:CHARACTER\s+VARYING|VARCHAR)"
    r"(?:\s*\(\s*(?:\d+|MAX)\s*\))?)",
    re.IGNORECASE,
)
COLUMN_NAME_RE = re.compile(r"\bALTER\s+COLUMN\s+([A-Za-z_][A-Za-z0-9_$]*)\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Policy:
    """Deterministic CI enforcement thresholds."""

    max_lock_wait_s: float = 5.0
    large_table_rows: int = 100_000
    idle_in_transaction_limit_s: float = 30.0
    require_lock_timeout: bool = True
    require_statement_timeout: bool = True
    require_verification: bool = True
    allow_destructive_with_gate: bool = True


@dataclass(slots=True)
class _ExecutionState:
    lock_timeout_ms: int = 0
    statement_timeout_ms: int = 0
    idle_limit_s: float = 30.0
    in_transaction: bool = False
    tx_start_line: int = 0
    tx_start_file: str = ""
    tx_max_lock: LockMode = LockMode.ACCESS_SHARE
    index_states: dict[str, str] = field(default_factory=dict)
    initial_index_states: dict[str, str] = field(default_factory=dict)
    constraint_states: dict[str, str] = field(default_factory=dict)
    pending_cic: list[tuple[str, Span]] = field(default_factory=list)
    pending_constraints: list[tuple[str, Span]] = field(default_factory=list)
    high_water_phase: int = 0


def parse_duration_ms(raw: str | None) -> int:
    if raw is None:
        return 0
    m = DURATION_RE.match(raw.strip().strip("'\""))
    if not m:
        return 0
    value = float(m.group(1))
    unit = (m.group(2) or "ms").lower()
    multiplier = {"ms": 1.0, "s": 1000.0, "min": 60_000.0, "m": 60_000.0, "h": 3_600_000.0}[unit]
    return int(value * multiplier)


def parse_duration_s(raw: str | None) -> float:
    return parse_duration_ms(raw) / 1000.0


def _fingerprint(rule_id: str, span: object, witness: dict[str, object]) -> dict[str, str]:
    payload = json.dumps(
        {"rule": rule_id, "span": str(span), "witness": witness},
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return {"baysoz-pglockplan/v1": digest[:20]}


def _make_finding(
    rule_id: str,
    span: Span | None,
    message: str,
    remediation: str,
    witness: dict[str, object],
    severity: Severity | None = None,
) -> Finding:
    title, default_severity = RULE_CATALOG[rule_id]
    resolved = span or Span("<bundle>", 1, 1, 1, 1)
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity if severity is not None else default_severity,
        message=message,
        span=resolved,
        remediation=remediation,
        witness=witness,
        fingerprints=_fingerprint(rule_id, resolved, witness),
    )


def _directive_value(st: Statement, name: str) -> str | None:
    for d in reversed(st.directives):
        if d.name == name:
            return d.value
    return None


def _safe_varchar_widening(st: Statement, catalog: CatalogSnapshot) -> bool:
    if st.subcommand != "ALTER COLUMN TYPE" or re.search(r"\bUSING\b", st.text, re.I):
        return False
    m = COLUMN_NAME_RE.search(st.text)
    t = ALTER_TYPE_RE.search(st.text)
    table = catalog.table(st.table or "")
    if not (m and t and table):
        return False
    old = table.columns.get(m.group(1).lower())
    if not old:
        return False
    om = VARCHAR_TYPE_RE.match(old.strip())
    if not om:
        return False
    old_limit = om.group(1)
    target = t.group(1)
    new_limit = target.split("(")[-1].split(")")[0].strip().upper() if "(" in target else "MAX"
    if old_limit.upper() == "MAX":
        return new_limit == "MAX"
    if new_limit == "MAX":
        return True
    return int(new_limit) > int(old_limit)


def _phase_for(st: Statement, directives: dict[str, str]) -> str:
    explicit = directives.get("phase")
    if explicit in PHASE_ORDER:
        return explicit
    if st.kind in {"config", "transaction"}:
        return "preamble"
    if st.kind == "verification":
        return "validate"
    if st.destructive or st.subcommand in {"DROP COLUMN", "DROP CONSTRAINT", "DROP NOT NULL"}:
        return "contract"
    if st.kind == "dml":
        return "backfill"
    if st.validate_constraint:
        return "validate"
    if st.not_valid or (
        st.kind == "index" and st.concurrently and st.command == "CREATE INDEX"
    ):
        return "expand"
    if st.command == "CREATE TABLE" or (
        st.subcommand == "ADD COLUMN" and not st.volatile_default
    ):
        return "expand"
    if st.subcommand in {"SET NOT NULL", "ALTER COLUMN TYPE", "ADD PRIMARY KEY", "ADD UNIQUE"}:
        return "cutover"
    if st.kind in {"index", "alter", "table", "trigger", "policy", "maintenance", "view", "lock"}:
        return "cutover"
    return "expand"


def _hold_estimate_s(st: Statement, catalog: CatalogSnapshot) -> float | None:
    if st.lock_mode is None:
        return None
    tbl = catalog.table(st.table or "")
    rows = tbl.rows if tbl else 0
    if rows <= 0:
        return 0.05
    if st.rewrite:
        return round(rows / catalog.rewrite_rows_per_second, 3)
    if st.command == "CREATE INDEX":
        factor = 1.0 if st.concurrently else 2.0
        return round(rows / (catalog.concurrent_index_build_rows_per_second * factor), 3)
    if st.subcommand in {"SET NOT NULL", "VALIDATE CONSTRAINT", "ADD FOREIGN KEY", "ADD CHECK"}:
        return round(rows / (catalog.rewrite_rows_per_second * 4.0), 3)
    if st.lock_mode >= LockMode.SHARE:
        return round(rows / (catalog.rewrite_rows_per_second * 8.0), 3)
    return 0.05


IDENT_SAFE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*(?:\.[A-Za-z_][A-Za-z0-9_$]*)*$")


def _quote_ident(name: str) -> str | None:
    """Return a safely quoted SQL identifier, or None for unusual input."""
    if not IDENT_SAFE_RE.match(name):
        return None
    return ".".join('"' + part.replace('"', '""') + '"' for part in name.split("."))


def _verification_for(st: Statement) -> str | None:
    if st.verification_query:
        return st.verification_query
    table = _quote_ident(st.table) if st.table else None
    if st.subcommand in {"ADD FOREIGN KEY", "ADD CHECK"} and table:
        return (
            "SELECT conname, convalidated FROM pg_constraint "  # noqa: S608
            f"WHERE conrelid = '{table}'::regclass AND NOT convalidated;"
        )
    if st.subcommand == "SET NOT NULL":
        m = COLUMN_NAME_RE.search(st.text)
        col = _quote_ident(m.group(1)) if m else None
        if col and table:
            return f"SELECT count(*) FROM {table} WHERE {col} IS NULL;"  # noqa: S608
    return None


def _phase_rank(phase: str) -> int:
    return PHASE_ORDER.index(phase) if phase in PHASE_ORDER else -1


def analyze(
    files: list[tuple[str, str]],
    catalog: CatalogSnapshot | None = None,
    policy: Policy | None = None,
    project: str = "migration",
) -> Analysis:
    """Analyze a SQL migration bundle and compute a deterministic release plan."""
    cat = catalog or CatalogSnapshot()
    pol = policy or Policy()
    state = _ExecutionState(
        idle_limit_s=pol.idle_in_transaction_limit_s,
        lock_timeout_ms=cat.default_lock_timeout_ms,
        statement_timeout_ms=cat.default_statement_timeout_ms,
    )
    for tbl in cat.tables.values():
        for idx in tbl.indexes:
            idx_name = str(idx.get("name", "")).lower()
            idx_state = "VALID" if idx.get("valid", idx.get("indisvalid", True)) else "INVALID"
            state.index_states[idx_name] = idx_state
            state.initial_index_states[idx_name] = idx_state
        for con in tbl.constraints:
            state.constraint_states[str(con.get("name", "")).lower()] = (
                "VALIDATED" if con.get("validated", True) else "UNVALIDATED"
            )

    findings: list[Finding] = []
    steps: list[PlanStep] = []
    queue_events: list[QueueEvent] = []
    parsed_files: list[MigrationFile] = []
    all_statements: list[Statement] = []

    graph = wait_for_graph(cat.sessions)
    for cycle in find_cycles(graph):
        findings.append(
            _make_finding(
                "PGP016",
                all_statements[0].span if all_statements else None,
                f"Wait-for graph contains a deadlock cycle: {' -> '.join(cycle)}",
                "Break the cycle by reordering DDL so all sessions acquire locks "
                "in a consistent relation order and by setting a bounded lock_timeout.",
                {"cycle": list(cycle)},
            )
        )

    for file_name, sql in files:
        try:
            lexed = split_statements(sql, file_name)
        except ValueError as exc:
            findings.append(
                _make_finding(
                    "PGP000",
                    None,
                    f"Failed to lex {file_name}: {exc}",
                    "Fix the unterminated literal or comment before gating the migration.",
                    {"file": file_name, "error": str(exc)},
                )
            )
            parsed_files.append(MigrationFile(file_name, ()))
            continue
        stmts = tuple(parse_statement(item) for item in lexed)
        parsed_files.append(MigrationFile(file_name, stmts))
        all_statements.extend(stmts)

    for (_, sql), mf in zip(files, parsed_files, strict=True):
        file_directives = {}
        first_span = mf.statements[0].span if mf.statements else None
        for d in collect_directives(sql, mf.name):
            if first_span is None or (d.span.line, d.span.column) < (
                first_span.line,
                first_span.column,
            ):
                file_directives[d.name] = d.value
        implicit_tx = file_directives.get("transaction", "on") != "off"
        had_explicit_tx = any(st.transaction_control == "BEGIN" for st in mf.statements)
        if implicit_tx and not had_explicit_tx:
            state.in_transaction = True
            state.tx_start_line = mf.statements[0].span.line if mf.statements else 1
            state.tx_start_file = mf.name
        for idx, st in enumerate(mf.statements):
            _process_statement(
                st,
                mf.name,
                idx,
                state,
                cat,
                pol,
                file_directives,
                findings,
                steps,
                queue_events,
            )
        if implicit_tx and not had_explicit_tx:
            state.in_transaction = False

    _check_missing_verifications(state, pol, findings)
    return Analysis(
        project=project,
        files=tuple(parsed_files),
        findings=tuple(findings),
        steps=tuple(steps),
        queue_events=tuple(queue_events),
        state_summary={
            "final_lock_timeout_ms": state.lock_timeout_ms,
            "final_statement_timeout_ms": state.statement_timeout_ms,
            "index_states": dict(state.index_states),
            "constraint_states": dict(state.constraint_states),
            "risk_score": sum(
                {
                    Severity.INFO: 0,
                    Severity.LOW: 1,
                    Severity.MEDIUM: 3,
                    Severity.HIGH: 7,
                    Severity.CRITICAL: 15,
                }[f.severity]
                for f in findings
            ),
        },
    )


def _process_statement(
    st: Statement,
    file_name: str,
    order: int,
    state: _ExecutionState,
    cat: CatalogSnapshot,
    pol: Policy,
    file_dirs: dict[str, str],
    findings: list[Finding],
    steps: list[PlanStep],
    queue_events: list[object],
) -> None:
    span = st.span
    directives = {**file_dirs, **{d.name: d.value for d in st.directives}}

    if st.transaction_control == "BEGIN":
        state.in_transaction = True
        state.tx_start_line = span.line
        state.tx_start_file = file_name
        state.tx_max_lock = LockMode.ACCESS_SHARE
    elif st.transaction_control in {"COMMIT", "ROLLBACK"}:
        if state.in_transaction and state.tx_max_lock >= LockMode.SHARE and (
            state.lock_timeout_ms <= 0 or state.idle_limit_s <= 0
        ):
            findings.append(
                _make_finding(
                    "PGP013",
                    span,
                    "Transaction held "
                    + state.tx_max_lock.label
                    + " lock without a bounded idle_in_transaction_session_timeout",
                    "Set idle_in_transaction_session_timeout (e.g. '10s') in the "
                    "session preamble and keep strong locks out of long transactions.",
                    {
                        "file": file_name,
                        "tx_start": f"{state.tx_start_file}:{state.tx_start_line}",
                        "max_lock": state.tx_max_lock.label,
                        "idle_limit_s": state.idle_limit_s,
                    },
                )
            )
        state.in_transaction = False
        state.tx_max_lock = LockMode.ACCESS_SHARE

    if st.set_name in {"lock_timeout", "statement_timeout", "idle_in_transaction_session_timeout"}:
        ms = parse_duration_ms(st.set_value)
        if st.set_name == "lock_timeout":
            state.lock_timeout_ms = ms
        elif st.set_name == "statement_timeout":
            state.statement_timeout_ms = ms
        elif st.set_name == "idle_in_transaction_session_timeout":
            state.idle_limit_s = ms / 1000.0
    for key, attr in (
        ("lock_timeout", "lock_timeout_ms"),
        ("statement_timeout", "statement_timeout_ms"),
        ("idle_in_transaction_session_timeout", "idle_limit_s"),
    ):
        if key in directives:
            raw = directives[key]
            parsed = parse_duration_s(raw) if attr == "idle_limit_s" else parse_duration_ms(raw)
            setattr(state, attr, parsed)

    override_mode = _directive_value(st, "lock_mode")
    if override_mode and st.lock_mode is None:
        st = replace(st, lock_mode=parse_lock_mode(override_mode))

    if st.non_transactional and state.in_transaction and not (
        st.concurrently and st.command == "CREATE INDEX"
    ):
        findings.append(
            _make_finding(
                "PGP017",
                span,
                f"{st.command} cannot run inside a transaction block (PostgreSQL 25001)",
                "Split this statement into its own autocommit step: "
                "--+pglockplan: transaction=off or close the transaction before it.",
                {"file": file_name, "command": st.command},
            )
        )

    if st.lock_mode is not None:
        state.tx_max_lock = max(state.tx_max_lock, st.lock_mode)

    if st.lock_mode is None and st.kind == "unknown":
        findings.append(
            _make_finding(
                "PGP019",
                span,
                f"Unrecognized statement lock profile: {st.text.splitlines()[0][:80]}",
                "Supply an explicit --+pglockplan: lock_mode=<MODE> directive or "
                "express the operation using documented DDL; no lock level is assumed.",
                {"file": file_name, "line": span.line, "command": st.command},
            )
        )

    strong = st.lock_mode is not None and st.lock_mode >= LockMode.SHARE
    if strong and pol.require_lock_timeout and state.lock_timeout_ms <= 0:
        findings.append(
            _make_finding(
                "PGP011",
                span,
                f"{st.lock_mode.label} lock requested with no bounded lock_timeout",
                "Add SET LOCAL lock_timeout = '2s' (or --+pglockplan: lock_timeout=2000) "
                "before the statement so a busy production queue cannot stall deploys.",
                {
                    "file": file_name,
                    "line": span.line,
                    "lock_mode": st.lock_mode.label,
                    "effective_lock_timeout_ms": state.lock_timeout_ms,
                },
            )
        )
    if (
        strong
        and (st.rewrite or st.lock_mode >= LockMode.SHARE)
        and pol.require_statement_timeout
        and state.statement_timeout_ms <= 0
    ):
        findings.append(
            _make_finding(
                "PGP012",
                span,
                f"Potentially long {st.lock_mode.label} DDL has no bounded statement_timeout",
                "Set statement_timeout to a value above the measured build time but "
                "bounded enough to fail fast (e.g. SET LOCAL statement_timeout = '15min').",
                {"file": file_name, "line": span.line, "rewrite": st.rewrite},
            )
        )

    _check_statement_rules(st, file_name, cat, pol, state, directives, findings)
    _check_queue(st, file_name, cat, pol, state, findings, queue_events)

    phase = _phase_for(st, directives)
    if phase in PHASE_ORDER:
        rank = _phase_rank(phase)
        state.high_water_phase = max(state.high_water_phase, rank)
    if phase != "preamble":
        step = PlanStep(
            phase=phase,
            order=order,
            file=file_name,
            line=span.line,
            statement=" ".join(st.text.split()),
            lock_mode=st.lock_mode.label if st.lock_mode is not None else None,
            hold_estimate_s=_hold_estimate_s(st, cat),
            verification_sql=_verification_for(st) if pol.require_verification else None,
            rationale=directives.get("rationale", ""),
        )
        steps.append(step)

    _update_state(st, state)
    if directives.get("verify") in {"indisvalid", "pg_index.indisvalid"}:
        state.pending_cic.clear()
    if directives.get("verify") in {"convalidated", "pg_constraint.convalidated"}:
        state.pending_constraints.clear()


def _check_statement_rules(
    st: Statement,
    file_name: str,
    cat: CatalogSnapshot,
    pol: Policy,
    state: _ExecutionState,
    directives: dict[str, str],
    findings: list[Finding],
) -> None:
    tbl = cat.table(st.table or "")
    rows = tbl.rows if tbl else 0
    large = rows >= pol.large_table_rows
    span = st.span
    witness: dict[str, object] = {
        "file": file_name,
        "line": span.line,
        "table": st.table,
        "object": st.index or st.constraint,
        "rows": rows,
        "lock_mode": st.lock_mode.label if st.lock_mode is not None else None,
    }

    if st.command == "CREATE INDEX" and not st.concurrently:
        sev = Severity.CRITICAL if large else Severity.HIGH
        findings.append(
            _make_finding(
                "PGP001",
                span,
                f"CREATE INDEX takes {st.lock_mode.label if st.lock_mode is not None else 'SHARE'} "
                f"lock and blocks writes on {st.table or '<table>'} ({rows} rows)",
                "Use CREATE INDEX CONCURRENTLY in autocommit mode and verify "
                "pg_index.indisvalid before switching application queries.",
                {**witness, "rewrite_estimate_s": _hold_estimate_s(st, cat)},
                sev,
            )
        )

    if st.concurrently and state.in_transaction:
        findings.append(
            _make_finding(
                "PGP002",
                span,
                f"{st.command} CONCURRENTLY requires autocommit but runs inside a transaction",
                "Close the transaction with COMMIT and run the concurrent build as a "
                "standalone statement; otherwise PostgreSQL raises error 25001.",
                witness,
            )
        )

    key = (st.index or "").lower()
    if st.if_not_exists and (
        state.initial_index_states.get(key) == "INVALID"
        or state.index_states.get(key) == "INVALID"
    ):
        findings.append(
            _make_finding(
                "PGP003",
                span,
                f"IF NOT EXISTS skips rebuilding INVALID index '{st.index}'",
                f"DROP INDEX CONCURRENTLY {st.index}; then re-run "
                "CREATE INDEX CONCURRENTLY without IF NOT EXISTS and check indisvalid.",
                {**witness, "index_state": "INVALID"},
            )
        )

    if st.subcommand == "ADD COLUMN" and st.lock_mode == LockMode.ACCESS_EXCLUSIVE:
        if st.volatile_default:
            findings.append(
                _make_finding(
                    "PGP005",
                    span,
                    f"Volatile DEFAULT forces a full table rewrite of {st.table or '<table>'}",
                    "Add the column nullable, backfill in bounded batches, then add the "
                    "generated/default expression and SET NOT NULL in a separate contract step.",
                    {**witness, "rewrite": True, "rewrite_estimate_s": _hold_estimate_s(st, cat)},
                    Severity.CRITICAL if rows > 0 else Severity.HIGH,
                )
            )

    if st.subcommand == "SET NOT NULL":
        col_m = COLUMN_NAME_RE.search(st.text)
        col = col_m.group(1).lower() if col_m else ""
        has_valid_check = any(
            c.get("validated") and col in str(c.get("expression", "")).lower()
            for c in (tbl.constraints if tbl else ())
        )
        if large and not has_valid_check:
            findings.append(
                _make_finding(
                    "PGP006",
                    span,
                    "SET NOT NULL performs a full validation scan under ACCESS EXCLUSIVE",
                    "Create CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT, then "
                    "SET NOT NULL (PostgreSQL 12+ reuses the validated CHECK without a scan).",
                    {**witness, "column": col, "scan_estimate_s": _hold_estimate_s(st, cat)},
                )
            )

    if st.subcommand == "ALTER COLUMN TYPE" and st.rewrite:
        if not _safe_varchar_widening(st, cat):
            findings.append(
                _make_finding(
                    "PGP007",
                    span,
                    f"Column type change rewrites {st.table or '<table>'} under ACCESS EXCLUSIVE",
                    "Use expand/contract: add a new column of the target type, backfill "
                    "in batches, swap reads, then drop the old column in a contract phase.",
                    {**witness, "rewrite_estimate_s": _hold_estimate_s(st, cat)},
                    Severity.CRITICAL if large else Severity.HIGH,
                )
            )

    if st.subcommand in {"ADD FOREIGN KEY", "ADD CHECK", "ADD PRIMARY KEY", "ADD UNIQUE"}:
        if not st.not_valid:
            findings.append(
                _make_finding(
                    "PGP008",
                    span,
                    f"{st.subcommand} scans {st.table or '<table>'} while holding "
                    f"{st.lock_mode.label if st.lock_mode is not None else 'ACCESS EXCLUSIVE'}",
                    (
                        "Split into ADD CONSTRAINT ... NOT VALID followed by a separate "
                        "VALIDATE CONSTRAINT step."
                        if st.subcommand in {"ADD FOREIGN KEY", "ADD CHECK"}
                        else "CREATE UNIQUE INDEX CONCURRENTLY then ALTER TABLE ... "
                        "ADD CONSTRAINT ... USING INDEX to avoid an exclusive build."
                    ),
                    {
                        **witness,
                        "subcommand": st.subcommand,
                        "scan_estimate_s": _hold_estimate_s(st, cat),
                    },
                    Severity.CRITICAL if large else Severity.MEDIUM,
                )
            )

    if st.destructive:
        gate = (
            directives.get("approved_destructive") == "true"
            and directives.get("phase") == "contract"
        )
        if not (pol.allow_destructive_with_gate and gate):
            findings.append(
                _make_finding(
                    "PGP010",
                    span,
                    f"Destructive operation {st.command} requires an explicit contract gate",
                    "Move the drop to a separate release after the cutover and mark it with "
                    "--+pglockplan: phase=contract --+pglockplan: approved_destructive=true.",
                    {**witness, "command": st.command, "objects": list(st.objects)},
                )
            )

    phase = _phase_for(st, directives)
    if phase in PHASE_ORDER and phase != "preamble" and _phase_rank(phase) < state.high_water_phase:
        findings.append(
            _make_finding(
                "PGP018",
                span,
                f"Phase '{phase}' appears after a later phase in the expand/contract plan",
                "Order statements as preamble -> expand -> backfill -> validate -> "
                "cutover -> contract so readers and writers stay compatible.",
                {**witness, "phase": phase, "high_water_phase": state.high_water_phase},
            )
        )


def _check_queue(
    st: Statement,
    file_name: str,
    cat: CatalogSnapshot,
    pol: Policy,
    state: _ExecutionState,
    findings: list[Finding],
    queue_events: list[QueueEvent],
) -> None:
    if st.lock_mode is None or not st.table or st.kind in {"config", "transaction", "verification"}:
        return
    event, blockers = simulate_queue(
        cat.sessions,
        st.table,
        st.lock_mode,
        state.lock_timeout_ms,
    )
    queue_events.append(event)
    witness: dict[str, object] = {
        "file": file_name,
        "line": st.span.line,
        "relation": st.table,
        "requested_mode": st.lock_mode.label,
        "blocking_sessions": list(blockers),
        "cascaded_waiters": list(event.cascaded_waiters),
        "wait_seconds": event.wait_seconds,
        "lock_timeout_ms": state.lock_timeout_ms,
    }
    if blockers and state.lock_timeout_ms > 0 and event.wait_seconds * 1000 > state.lock_timeout_ms:
        findings.append(
            _make_finding(
                "PGP015",
                st.span,
                f"Lock request would exceed lock_timeout: {event.reason}",
                "Reduce contention first (cancel long idle transactions), raise the "
                "timeout only within the deploy SLA, or rewrite as a non-blocking "
                "CONCURRENTLY / NOT VALID operation.",
                witness,
            )
        )
    elif blockers and state.lock_timeout_ms <= 0:
        findings.append(
            _make_finding(
                "PGP014",
                st.span,
                f"Unbounded lock queue behind {', '.join(blockers)}: {event.reason}",
                "Configure a bounded lock_timeout and drain conflicting long-running "
                "transactions before applying the migration.",
                witness,
            )
        )
    elif blockers and event.wait_seconds > pol.max_lock_wait_s:
        findings.append(
            _make_finding(
                "PGP014",
                st.span,
                f"Estimated lock wait {event.wait_seconds}s exceeds SLA {pol.max_lock_wait_s}s",
                "Retry with backoff after the conflicting transactions finish, or use "
                "a non-blocking online DDL pattern.",
                witness,
                Severity.HIGH,
            )
        )
    if event.cascaded_waiters:
        findings.append(
            _make_finding(
                "PGP014",
                st.span,
                "Queued lock by "
                + ", ".join(event.cascaded_waiters)
                + " causes head-of-line blocking for weaker readers",
                "Avoid queueing ACCESS EXCLUSIVE behind active transactions; set "
                "lock_timeout so the request fails fast instead of stalling readers.",
                witness,
                Severity.HIGH if state.lock_timeout_ms > 0 else Severity.CRITICAL,
            )
        )
    long_idle = [
        s.session_id
        for s in cat.sessions
        if s.idle_in_transaction and s.age_seconds > state.idle_limit_s > 0
    ]
    if long_idle and st.lock_mode >= LockMode.SHARE:
        findings.append(
            _make_finding(
                "PGP013",
                st.span,
                "Idle-in-transaction sessions hold locks longer than the configured limit",
                "Enforce idle_in_transaction_session_timeout on application roles and "
                "terminate stale sessions before acquiring migration locks.",
                {**witness, "idle_sessions": long_idle, "idle_limit_s": state.idle_limit_s},
            )
        )


def _update_state(st: Statement, state: _ExecutionState) -> None:
    if st.command == "CREATE INDEX" and st.index:
        key = st.index.lower()
        if st.concurrently:
            state.index_states[key] = "BUILDING"
            state.pending_cic.append((key, st.span))
        else:
            state.index_states[key] = "VALID"
    elif st.command == "DROP INDEX" and st.concurrently:
        for name in st.objects:
            state.index_states[name.lower()] = "DROPPED"
            state.pending_cic = [
                entry for entry in state.pending_cic if entry[0] != name.lower()
            ]
    elif st.subcommand in {"ADD FOREIGN KEY", "ADD CHECK"} and st.constraint:
        key = st.constraint.lower()
        if st.not_valid:
            state.constraint_states[key] = "UNVALIDATED"
            state.pending_constraints.append((key, st.span))
        else:
            state.constraint_states[key] = "VALIDATED"
    elif st.validate_constraint and st.constraint:
        key = st.constraint.lower()
        state.constraint_states[key] = "VALIDATED"
        state.pending_constraints = [
            entry for entry in state.pending_constraints if entry[0] != key
        ]
    elif st.kind == "verification":
        state.pending_cic = []


def _check_missing_verifications(
    state: _ExecutionState,
    pol: Policy,
    findings: list[Finding],
) -> None:
    if not pol.require_verification:
        return
    for key, span in state.pending_cic:
        findings.append(
            _make_finding(
                "PGP004",
                span,
                f"Concurrent index '{key}' has no pg_index.indisvalid verification gate",
                "After CREATE INDEX CONCURRENTLY, query pg_index.indisvalid and fail "
                "the deployment if any index is INVALID before switching traffic.",
                {
                    "index": key,
                    "file": span.file,
                    "line": span.line,
                    "index_state": "BUILDING",
                },
            )
        )
    for key, span in state.pending_constraints:
        findings.append(
            _make_finding(
                "PGP009",
                span,
                f"Constraint '{key}' remains UNVALIDATED at the end of the bundle",
                "Schedule VALIDATE CONSTRAINT in a separate validate phase so existing "
                "rows are checked without an exclusive lock.",
                {
                    "constraint": key,
                    "file": span.file,
                    "line": span.line,
                    "constraint_state": "UNVALIDATED",
                },
            )
        )
