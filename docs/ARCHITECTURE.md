# Architecture — `baysoz-pglockplan`

**Attribution:** Baysöz Labs <baysozlabs@proton.me> — `https://github.com/yazilimbaysoz-svg/baysoz-pglockplan`

## Design Invariants
- Pure Python 3.13 standard library; no runtime dependencies; `uv`/`hatchling` packaging.
- Zero network access, zero PostgreSQL connections, zero local LLMs, zero filesystem writes outside optional `--output`.
- Deterministic: identical `(SQL files, catalog, policy, sessions, CLI flags)` produce byte-identical text, JSON, and SARIF reports.
- Fail-closed on invalid SQL (`PGP000`) and unrecognized DDL lock profiles (`PGP019`).

## Pipeline

```
SQL paths -> loader.collect_sql()
          -> lexer.split_statements() + collect_directives()
          -> parser.parse_statement()
          -> analyzer.analyze(files, catalog, policy, project)
               |-- _ExecutionState (timeouts, tx scope, index/constraint state, phase high-water)
               |-- locks.simulate_queue() / wait_for_graph() / find_cycles()
               |-- RULE_CATALOG PGP000..PGP019 -> Findings + fingerprints
               |-- release plan (preamble -> expand -> backfill -> validate -> cutover -> contract)
          -> report.to_text() | to_json() | to_sarif() -> cli.exit_code()
```

## Modules

| Module | Responsibility |
| --- | --- |
| `model.py` | `LockMode` (8 PostgreSQL table lock levels), `Severity`, `PHASE_ORDER`, `Span`, `Token`, `Directive`, `Statement`, `MigrationFile`, `TableCatalog`, `ActiveSession`, `CatalogSnapshot`, `Finding`, `PlanStep`, `QueueEvent`, `Analysis` |
| `locks.py` | Documented PostgreSQL 17/18 table lock conflict matrix (21 upper-triangular pairs symmetrized to 38 ordered pairs), 4-mode row-lock conflict matrix, `parse_lock_mode`, `conflicts`, `row_conflicts`, `wait_for_graph`, `find_cycles`, `simulate_queue`, `lock_mode_pairs` |
| `lexer.py` | Nested block comments, standard/escaped/dollar-quoted strings, quoted identifiers, `--+pglockplan: key=value` directives, absolute 1-based line/column spans, code-only statement text; raises `SQLLexError` |
| `parser.py` | Statement kind/lock-profile resolution for `CREATE INDEX [CONCURRENTLY]`, `ALTER TABLE` subcommands, `CREATE/DROP TABLE|INDEX|TRIGGER|POLICY|VIEW|MATERIALIZED VIEW`, `TRUNCATE`, `LOCK TABLE`, `REINDEX [CONCURRENTLY]`, `VACUUM [FULL]`, `CLUSTER`, `REFRESH MATERIALIZED VIEW [CONCURRENTLY]`, `ANALYZE`, `SET/RESET`, transaction control, DML/SELECT with row-level lock detection |
| `analyzer.py` | `Policy`, `_ExecutionState`, `parse_duration_ms`, identifier-safe verification SQL construction, `_hold_estimate_s`, 20-rule deterministic engine, queue simulation and phase planning, SHA-256 partial fingerprints |
| `loader.py` | Strict JSON loaders for catalog/policy and `--session` overrides; accepts optional `attribution` metadata key; `collect_sql()` for files and directories |
| `report.py` | `VERSION`, `ATTRIBUTION`, `HOMEPAGE`; `to_text`, `to_json`, `to_sarif` (SARIF 2.1.0 with `driver.organization`, rule metadata, exact `region`, `partialFingerprints`, witness/remediation properties) |
| `cli.py` | `argparse` surface, `--version`/`--help` attribution, `--format`, `--output`, `--fail-on`, policy overrides; exit codes `0=PASS`, `1=gate failure`, `2=input error` |

## Lock-Queue Model

`simulate_queue()` walks statements in migration order with an `_ExecutionState`:
- Transaction scope is tracked from `BEGIN`/`START TRANSACTION` to `COMMIT`/`ROLLBACK`; `tx_max_lock` holds the strongest lock acquired in the transaction and is retained until commit.
- Active sessions from the catalog (plus `--session` overrides) are matched by relation and checked with `conflicts(requested, held)`. Session age and idle flags drive `PGP013` and wait estimation.
- PostgreSQL lock-queue fairness is modeled by checking queued conflicting requests (`queued_conflicts`): a new compatible request still waits behind a queued stronger lock, and cascaded waiters are recorded in `QueueEvent.cascaded_waiters`.
- `wait_for_graph()` + `find_cycles()` detect deadlock cycles (`PGP016`).
- Effective `lock_timeout_ms`/`statement_timeout_ms` come from `SET [LOCAL] ...` statements or `--+pglockplan:` directives; `PGP015` flags estimated waits beyond `lock_timeout`, `PGP014` flags unbounded head-of-line waits.

## State Machines
- **Concurrent index:** `CREATE INDEX CONCURRENTLY` sets `pending_cic`; `DROP INDEX CONCURRENTLY` / `REINDEX CONCURRENTLY INDEX` clears invalid state; catalog `index_states` (e.g. `INVALID`) are seeded at analysis start. `IF NOT EXISTS` against a known INVALID index raises `PGP003`; absence of a `pg_index.indisvalid` verification query raises `PGP004`.
- **Constraints:** `ADD CONSTRAINT ... NOT VALID` sets `constraint_states[name] = "NOT VALID"`; `VALIDATE CONSTRAINT` sets `"VALIDATED"`. `SET NOT NULL` is permitted without a scan only when a matching validated `CHECK` exists in the catalog (`PGP006`).

## Hold-Time Estimation
`_hold_estimate_s()` combines catalog `rows`/`size_bytes` with operation-specific per-row or per-byte cost factors (`CREATE INDEX`, `SET NOT NULL`, `ALTER COLUMN TYPE`, `ADD CONSTRAINT`, `DROP COLUMN`, `VACUUM FULL`, etc.). Estimates are explicitly labeled `hold~=` in text output; they are planning heuristics, not benchmark claims.

## Rule Catalog (`PGP000`–`PGP019`)

| ID | Severity | Gate |
| --- | --- | --- |
| PGP000 | CRITICAL | Invalid SQL input |
| PGP001 | HIGH | Blocking index build on existing table |
| PGP002 | CRITICAL | `CREATE INDEX CONCURRENTLY` inside transaction block |
| PGP003 | CRITICAL | `IF NOT EXISTS` masks an `INVALID` index |
| PGP004 | HIGH | Missing `pg_index.indisvalid` verification gate |
| PGP005 | CRITICAL | Volatile `DEFAULT` forces a full table rewrite |
| PGP006 | HIGH | Blocking `SET NOT NULL` validation scan |
| PGP007 | CRITICAL | Blocking column type rewrite (safe `VARCHAR` widening excluded) |
| PGP008 | HIGH | Blocking constraint addition without `NOT VALID` |
| PGP009 | MEDIUM | Constraint left `UNVALIDATED` |
| PGP010 | CRITICAL | Destructive DDL requires `phase=contract` + `approved_destructive=true` |
| PGP011 | HIGH | Missing bounded `lock_timeout` preamble |
| PGP012 | MEDIUM | Missing bounded `statement_timeout` preamble |
| PGP013 | HIGH | Idle-in-transaction lock amplification |
| PGP014 | CRITICAL | Lock-queue head-of-line blocking |
| PGP015 | CRITICAL | `lock_timeout` exceeded on migration lock |
| PGP016 | CRITICAL | Deadlock cycle in wait-for graph |
| PGP017 | CRITICAL | Non-transactional command inside transaction block |
| PGP018 | HIGH | Expand/contract phase-order or verification violation |
| PGP019 | MEDIUM | Unrecognized DDL with unknown lock profile |

## Security Posture of Generated Verification SQL
Verification recipes (e.g. `pg_index.indisvalid`, `pg_constraint.convalidated`, `IS NULL` checks) are advisory strings printed in reports; the tool never executes them. Identifiers pass `_quote_ident()` (`^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*)*$`) and are double-quote escaped before interpolation; the two Bandit/Ruff `S608` sites carry targeted `noqa: S608` annotations because input is validated before construction.

---
Baysöz Labs <baysozlabs@proton.me>
