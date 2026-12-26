# Changelog — `baysoz-pglockplan`

**Attribution:** Baysöz Labs <baysozlabs@proton.me> — `https://github.com/yazilimbaysoz-svg/baysoz-pglockplan`

## 1.0.0 (2026-12-26)
- Initial production release by **Baysöz Labs <baysozlabs@proton.me>**.
- Deterministic Python 3.13 stdlib CLI (`pglockplan`) and importable library (`baysoz_pglockplan`).
- PostgreSQL 8-level table lock conflict matrix (38 ordered pairs) and 4-level row-lock conflict matrix.
- Lock-queue, head-of-line cascade, and wait-for deadlock cycle simulation with active-session snapshots and `--session` overrides.
- `--+pglockplan:` directive parser, `indisvalid` / `convalidated` state machines, and expand/contract release phase planner.
- 20 deterministic rules `PGP000`–`PGP019` with SHA-256 partial fingerprints and remediation guidance.
- Text, JSON, and SARIF 2.1.0 report formats; `--fail-on` severity gate; exit codes `0`, `1`, `2`.
- 70 passing tests; `ruff check --select E,F,W,S,B .` and `semgrep --config p/default --error .` clean.
