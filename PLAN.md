# Engineering Plan — `baysoz-pglockplan`

**Attribution:** Baysöz Labs <baysozlabs@proton.me> — `https://github.com/yazilimbaysoz-svg/baysoz-pglockplan`

## Phase 0 — Research & Differentiation (complete)
- Audited 100 existing Baysöz Labs repositories in `/home/runner/work/_temp/existing-repos.json`; confirmed no PostgreSQL DDL/lock-queue planner.
- Mined live GitHub repositories and open issues for 2026 PostgreSQL migration pain points (`pgplex/pgschema`, `sbdchd/squawk`, `supabase/cli`, `robert-sjoblom/pg-migration-lint`, `awslabs/aurora-dsql-orms`).
- Selected Python 3.13 stdlib + `uv`/`hatchling` for zero-dependency CI portability.

## Phase 1 — Deterministic Core (complete)
- Implemented lexer with exact spans, nested comments, dollar-quoted strings, and `--+pglockplan:` directives.
- Implemented DDL parser covering index builds, column/constraint alterations, destructive DDL, non-transactional commands, and verification queries.
- Implemented PostgreSQL table/row lock conflict matrices, wait-for cycle detection, and queue/cascade simulation.
- Implemented `PGP000`–`PGP019`, catalog/policy JSON loaders, SHA-256 finding fingerprints, and text/JSON/SARIF 2.1.0 report renderers.
- Added 70 unit/integration tests covering conflict symmetry, lexer edge cases, parser lock profiles, state machines, and CLI exit codes.

## Phase 2 — Enterprise Packaging & Quality Gates (in progress)
- Author required documentation: `README.md`, `docs/MARKET_RESEARCH.md`, `docs/ARCHITECTURE.md`, `PLAN.md`, `SECURITY.md`, `CHANGELOG.md`.
- Add `.github/workflows/ci.yml` and `.gitignore`.
- Enforce attribution `Baysöz Labs <baysozlabs@proton.me>` on every public file and CLI surface; no corporate legal suffix.
- Pass exact gate chain: `uv venv && uv pip install -e . && uv pip install pytest && uv run pytest -q && ruff check --select E,F,W,S,B . && semgrep --config p/default --error .`.

## Phase 3 — Supreme Grand Jury Tribunal
- Execute live adversarial inputs: blocking index builds, CIC in transactions, `IF NOT EXISTS` on INVALID indexes, volatile defaults, type rewrites, `NOT VALID` sequences, destructive DDL with/without contract gate, idle-in-transaction sessions, deadlock cycles, malformed SQL, nested comments/dollar quotes, hostile identifiers, and invalid catalog/policy JSON.
- Confirm zero stubs, zero hallucinations, deterministic repeated runs, correct exit codes, valid SARIF 2.1.0, and universal attribution.

## Phase 4 — Release
- Publish public repository `yazilimbaysoz-svg/baysoz-pglockplan` with description and topics.
- Emit `/home/runner/work/yazilimbaysoz-svg/yazilimbaysoz-svg/.factory-result.json` with `name`, `description`, `url`, `highlights`, `stack`.

## Non-Goals
- No live PostgreSQL connection, no advisory-lock execution, no migration runner, no daemon, no LLM integration, no bundled database binaries.
