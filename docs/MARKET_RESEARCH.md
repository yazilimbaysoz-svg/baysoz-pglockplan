# Market Research — `baysoz-pglockplan`

**Attribution:** Baysöz Labs <baysozlabs@proton.me> — `https://github.com/yazilimbaysoz-svg/baysoz-pglockplan`
**Research window:** 2026-12-26 (live `gh search repos` / `gh search issues`)

## 1. Portfolio Gap Analysis

`/home/runner/work/_temp/existing-repos.json` contains 100 Baysöz Labs repositories. The portfolio is dense with offline deterministic oracle/SARIF CI gates for OpenTelemetry, Kubernetes admission, Prometheus relabeling, HTTP semantics, RBAC lattices, advisory caching, SBOM/Vault/IAM boundaries (`baysoz-spanpact`, `baysoz-deploysafe`, `originbound`, `baysoz-queueproof`, `baysoz-rbaclattice`, `baysoz-cachetrap`, `baysoz-relabelaudit`, `baysoz-quotabound`, `baysoz-opampcanon`, `baysoz-admitgate`, `baysoz-adcslattice`, ...). No repository models PostgreSQL table/row lock conflicts, migration lock queues, `CREATE INDEX CONCURRENTLY` lifecycle, or expand/contract release ordering.

This project fills that exact production-operations gap with the same house style: fully offline, deterministic, CI-first, SARIF 2.1.0 output, zero daemons and zero network access.

## 2. Live Ecosystem Signals

### Repository gravity (`gh search repos`)
| Query / repository | Stars | Observation |
| --- | ---: | --- |
| `kubernetes/kubernetes` | 127,888 | Orchestration gravitational center; migrations are a top deployment failure mode |
| `supabase/supabase` | 116,412 | Massive managed-Postgres surface; DDL safety is core to release engineering |
| `minikube` / `helm` / `k3s` / `argo-cd` | 32,318 / 30,829 / 34,813 / 24,929 | GitOps deploy pipeline context where a failed migration stalls rollouts |
| `sbdchd/squawk` | 1,314 | Established static PostgreSQL migration linter; proves category demand |
| `pgplex/pgschema` | 1,118 | Actively updated 2026-12-26; declarative schema workflows with `apply` |
| `flvmnt/pgfence` | 11 | Fresh 2026 micro-tooling around Postgres migration safety |

### Unresolved / recently active issues (`gh search issues`)
- `pgplex/pgschema`: **"Replanning after interrupted CREATE INDEX CONCURRENTLY ignores the invalid index"** (open, 2026-09-13) — concurrent index failures leave `indisvalid = false` state that must be modeled, not assumed away.
- `sbdchd/squawk`: **"CREATE INDEX CONCURRENTLY IF NOT EXISTS could be invalid"** (open, 2026-07-08) — `IF NOT EXISTS` quietly masks an INVALID index.
- `robert-sjoblom/pg-migration-lint`: **"New rule idea: CREATE INDEX CONCURRENTLY can leave an INVALID index behind"** (open) — ecosystem-wide gap in static analysis.
- `supabase/cli`: **"Migrations: a configurable session preamble (for example lock_timeout) applied to every migration file"** (open, 2026-11-10) — bounded `lock_timeout`/`statement_timeout` preambles are a real unmet release requirement.
- `pgplex/pgschema`: closed issues **"Lock timeout and retries"**, **"apply: option to hold an advisory lock and run the whole migration on one session"**, **"apply: precondition query to restrict migrations to an approved maintenance window"** — lock wait and session-level control are recurring topics.
- `cntryl/cassie`, `stokaro/ptah`, `awslabs/aurora-dsql-orms`: `NOT VALID` foreign-key constraint guidance — split add/validate remains a recurring 2026 pain point.

## 3. Why Centralized Static Linters Are Insufficient

`squawk` and `pg-migration-lint` classify single statements, but production outages are caused by *interaction effects*:

1. **Lock queue fairness:** a queued `ACCESS EXCLUSIVE` request blocks subsequent `ACCESS SHARE` readers even though they would not conflict with the current holder (head-of-line blocking).
2. **Transaction scope:** `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `REINDEX CONCURRENTLY`, `VACUUM` and `CREATE DATABASE` cannot run inside a transaction block (PostgreSQL error `25001`).
3. **State across files:** an `INVALID` index or unvalidated constraint produced by release N determines whether `IF NOT EXISTS` or `SET NOT NULL` is safe in release N+1.
4. **Live session contention:** a long-running `ACCESS SHARE` reporting session turns a 2-second `lock_timeout` into a deploy failure, or with unbounded timeout into an incident.
5. **Phase ordering:** destructive `contract` steps before `backfill`/`validate` break rolling deploys.

`baysoz-pglockplan` models these interactions offline from SQL + a catalog/session JSON snapshot, producing a deterministic risk score, release phase plan, lock-queue simulation, and SARIF 2.1.0 results suitable for CI gating.

## 4. Product Positioning

- **Not** a Postgres server, proxy, or live migration executor: zero cluster connections, zero network calls, safe to run in untrusted PR CI.
- **Not** a replacement for `pgschema`/`squawk`: complementary offline lock-queue + expand/contract planner with SARIF emission.
- **Differentiator:** 8-mode PostgreSQL table lock conflict matrix (38 ordered conflict pairs), 4-mode row-lock conflict matrix, wait-for cycle detection, queue cascade simulation, `indisvalid`/`convalidated` state machines, and 20 deterministic rules `PGP000`–`PGP019`.

---
Baysöz Labs <baysozlabs@proton.me>
