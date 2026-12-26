# baysoz-pglockplan

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-pglockplan/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-pglockplan/actions/workflows/ci.yml)
![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)
![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)
![Ruff](https://img.shields.io/badge/lint-ruff-D7FF64.svg)
![Semgrep](https://img.shields.io/badge/security-semgrep-00C2B2.svg)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-6E4A7E.svg)

**Offline PostgreSQL DDL lock-queue simulator, expand/contract release planner, and deterministic SARIF 2.1.0 CI gate.**
Built by **Baysöz Labs <baysozlabs@proton.me>** · `https://github.com/yazilimbaysoz-svg/baysoz-pglockplan`

`pglockplan` reads SQL migration files plus an optional offline catalog/session snapshot and predicts what happens to your production lock queue *before* a deploy. It models PostgreSQL's 8 table lock levels, 4 row lock levels, transaction scope, `CREATE INDEX CONCURRENTLY` / `NOT VALID` state machines, head-of-line blocking, deadlock cycles, and expand/contract phase ordering. Zero network calls, zero database connections, zero local LLMs.

## Install

```bash
uv venv
uv pip install -e .
uv run pglockplan --version
# pglockplan 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
```

Requires Python 3.13+. Runtime dependencies: none (standard library only).

## Quick Start

```bash
# Zero-downtime expand/contract migration -> PASS
uv run pglockplan examples/002_safe.sql --catalog examples/catalog_safe.json --project baysoz-orders-safe

# Anti-pattern migration -> BLOCK (exit 1)
uv run pglockplan examples/001_unsafe.sql --catalog examples/catalog.json --project baysoz-orders

# CI integration (GitHub Code Scanning compatible)
uv run pglockplan migrations/ --catalog catalog.json --format sarif --output pglockplan.sarif --fail-on high
```

Use `--session 'id=s1,lock=ACCESS EXCLUSIVE,relation=public.orders,age=42,idle=true'` to inject a live blocker, `--policy policy.json` to tune thresholds, `--format {text,json,sarif}`, `--output PATH`, and `--fail-on {never,low,medium,high,critical}`.

### Real CLI Output — Passing Expand/Contract Migration

Command: `uv run pglockplan examples/002_safe.sql --catalog examples/catalog_safe.json --project baysoz-orders-safe`

```text
baysoz-pglockplan 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
project=baysoz-orders-safe verdict=PASS risk_score=0 findings=0
effective_lock_timeout_ms=2000 effective_statement_timeout_ms=900000

FINDINGS: none (all deterministic gates passed)

RELEASE PLAN
  003 expand    examples/002_safe.sql:8 lock=ACCESS EXCLUSIVE       hold~=  18.750s ALTER TABLE public.orders ADD COLUMN audit_token uuid
  004 expand    examples/002_safe.sql:10 lock=SHARE UPDATE EXCLUSIVE hold~=  37.500s ALTER TABLE public.orders ADD CONSTRAINT chk_orders_status_not_null CHECK (status IS NOT NULL) N
       verify: SELECT conname, convalidated FROM pg_constraint WHERE conrelid = '"public"."orders"'::regclass AND NOT convalidated;
  005 expand    examples/002_safe.sql:13 lock=SHARE UPDATE EXCLUSIVE hold~=  48.000s CREATE INDEX CONCURRENTLY idx_orders_created_at ON public.orders (created_at)
       verify: SELECT c.relname, i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE NOT i.indisvalid;
  006 backfill  examples/002_safe.sql:15 lock=ROW EXCLUSIVE          hold~=   0.050s UPDATE public.orders SET audit_token = gen_random_uuid() WHERE audit_token IS NULL
  007 validate  examples/002_safe.sql:17 lock=ACCESS SHARE           hold~=   0.050s SELECT c.relname, i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE NOT
       verify: SELECT c.relname, i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE NOT i.indisvalid
  008 validate  examples/002_safe.sql:21 lock=SHARE UPDATE EXCLUSIVE hold~=  37.500s ALTER TABLE public.orders VALIDATE CONSTRAINT chk_orders_status_not_null
  009 contract  examples/002_safe.sql:24 lock=ACCESS EXCLUSIVE       hold~=  18.750s ALTER TABLE public.orders DROP COLUMN notes

LOCK QUEUE SIMULATION
  GRANTED wait=0.000s ACCESS EXCLUSIVE on public.orders :: lock granted immediately; no conflicting holders or queued waiters
  GRANTED wait=0.000s SHARE UPDATE EXCLUSIVE on public.orders :: lock granted immediately; no conflicting holders or queued waiters
  GRANTED wait=0.000s SHARE UPDATE EXCLUSIVE on public.orders :: lock granted immediately; no conflicting holders or queued waiters
  GRANTED wait=0.000s SHARE UPDATE EXCLUSIVE on public.orders :: lock granted immediately; no conflicting holders or queued waiters
  GRANTED wait=0.000s ACCESS EXCLUSIVE on public.orders :: lock granted immediately; no conflicting holders or queued waiters

Attribution: Baysöz Labs <baysozlabs@proton.me>
```

### Real CLI Output — Blocked Unsafe Migration (excerpt)

Command: `uv run pglockplan examples/001_unsafe.sql --catalog examples/catalog.json --project baysoz-orders` (exit `1`)

```text
baysoz-pglockplan 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
project=baysoz-orders verdict=BLOCK risk_score=318 findings=34
effective_lock_timeout_ms=0 effective_statement_timeout_ms=0

FINDINGS
  [PGP011] HIGH     examples/001_unsafe.sql:6:1 — SHARE lock requested with no bounded lock_timeout
      fix: Add SET LOCAL lock_timeout = '2s' (or --+pglockplan: lock_timeout=2000) before the statement so a busy production queue cannot stall deploys.
  [PGP012] MEDIUM   examples/001_unsafe.sql:6:1 — Potentially long SHARE DDL has no bounded statement_timeout
      fix: Set statement_timeout to a value above the measured build time but bounded enough to fail fast (e.g. SET LOCAL statement_timeout = '15min').
  [PGP001] CRITICAL examples/001_unsafe.sql:6:1 — CREATE INDEX takes SHARE lock and blocks writes on public.orders (48000000 rows)
      fix: Use CREATE INDEX CONCURRENTLY in autocommit mode and verify pg_index.indisvalid before switching application queries.
  [PGP014] CRITICAL examples/001_unsafe.sql:6:1 — Unbounded lock queue behind reporting-etl-17: no bounded lock_timeout; request may wait indefinitely behind reporting-etl-17
      fix: Configure a bounded lock_timeout and drain conflicting long-running transactions before applying the migration.
  [PGP013] HIGH     examples/001_unsafe.sql:6:1 — Idle-in-transaction sessions hold locks longer than the configured limit
      fix: Enforce idle_in_transaction_session_timeout on application roles and terminate stale sessions before acquiring migration locks.
  [PGP002] CRITICAL examples/001_unsafe.sql:8:1 — CREATE INDEX CONCURRENTLY requires autocommit but runs inside a transaction
      fix: Close the transaction with COMMIT and run the concurrent build as a standalone statement; otherwise PostgreSQL raises error 25001.
  [PGP003] CRITICAL examples/001_unsafe.sql:8:1 — IF NOT EXISTS skips rebuilding INVALID index 'idx_orders_status'
      fix: DROP INDEX CONCURRENTLY idx_orders_status; then re-run CREATE INDEX CONCURRENTLY without IF NOT EXISTS and check indisvalid.
  ... (26 additional findings omitted from this excerpt)
  [PGP004] HIGH     examples/001_unsafe.sql:8:1 — Concurrent index 'idx_orders_status' has no pg_index.indisvalid verification gate
      fix: After CREATE INDEX CONCURRENTLY, query pg_index.indisvalid and fail the deployment if any index is INVALID before switching traffic.

RELEASE PLAN
  002 cutover   examples/001_unsafe.sql:6 lock=SHARE                  hold~=  96.000s CREATE INDEX idx_orders_status ON public.orders (status)
  003 expand    examples/001_unsafe.sql:8 lock=SHARE UPDATE EXCLUSIVE hold~= 192.000s CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_orders_status ON public.orders (status)
       verify: SELECT c.relname, i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE NOT i.indisvalid;
  ... (full plan covers lines 10, 12, 14, 16, 19)

LOCK QUEUE SIMULATION
  BLOCKED wait=42.000s SHARE on public.orders :: no bounded lock_timeout; request may wait indefinitely behind reporting-etl-17
  GRANTED wait=0.000s SHARE UPDATE EXCLUSIVE on public.orders :: lock granted immediately; no conflicting holders or queued waiters
  ... (5 additional queue events)

Attribution: Baysöz Labs <baysozlabs@proton.me>
```

## Directives & Catalog

Control planning inline with SQL comments:

```sql
--+pglockplan: phase=preamble --+pglockplan: lock_timeout=2000 --+pglockplan: statement_timeout=900000
SET LOCAL lock_timeout = '2s';
--+pglockplan: phase=contract --+pglockplan: approved_destructive=true
ALTER TABLE public.orders DROP COLUMN notes;
```

`--catalog examples/catalog.json` supplies table row/size estimates, existing indexes, validated constraints, columns, and active sessions. See `examples/catalog_safe.json` for a complete schema.

## Architecture

```text
SQL -> lexer (spans, directives) -> parser (lock profiles)
    -> analyzer (state machines, lock matrix, queue simulation, PGP000..PGP019)
    -> report (text | JSON | SARIF 2.1.0)
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module boundaries, the 38-pair conflict matrix, queue fairness semantics, and verification-SQL hardening; [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md) for live 2026 GitHub trend and issue evidence; [PLAN.md](PLAN.md), [SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md).

## Rules

`PGP000` invalid SQL · `PGP001` blocking index build · `PGP002` CIC in transaction · `PGP003` `IF NOT EXISTS` masks INVALID index · `PGP004` missing `indisvalid` gate · `PGP005` volatile default rewrite · `PGP006` blocking `SET NOT NULL` · `PGP007` column type rewrite · `PGP008` constraint add without `NOT VALID` · `PGP009` unvalidated constraint · `PGP010` destructive DDL gate · `PGP011` `lock_timeout` preamble · `PGP012` `statement_timeout` preamble · `PGP013` idle-in-transaction · `PGP014` head-of-line blocking · `PGP015` lock timeout exceeded · `PGP016` deadlock cycle · `PGP017` non-transactional command in transaction · `PGP018` phase ordering · `PGP019` unknown DDL lock profile.

## Quality Gates

```bash
uv venv && uv pip install -e . && uv pip install pytest \
  && uv run pytest -q \
  && ruff check --select E,F,W,S,B . \
  && semgrep --config p/default --error .
```

70 tests pass; Ruff and Semgrep report zero findings.

## License & Attribution

MIT License — Copyright (c) 2026 **Baysöz Labs <baysozlabs@proton.me>**. See [LICENSE](LICENSE).
