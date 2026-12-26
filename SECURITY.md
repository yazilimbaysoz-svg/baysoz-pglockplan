# Security Policy — `baysoz-pglockplan`

**Attribution:** Baysöz Labs <baysozlabs@proton.me> — `https://github.com/yazilimbaysoz-svg/baysoz-pglockplan`
**Version:** 1.0.0

## Threat Model
`baysoz-pglockplan` is an offline static analyzer intended for untrusted pull-request CI. It parses SQL migration files and JSON catalog/policy snapshots and emits reports. It never opens network sockets, never connects to PostgreSQL, never invokes a shell or subprocess, and never executes generated SQL.

## Hardening Controls
- **No runtime dependencies:** Python 3.13 standard library only; supply-chain surface limited to `uv`/`hatchling` build and `pytest`/`ruff`/`semgrep` dev tooling.
- **Strict JSON loading:** `loader.load_catalog()` and `loader.load_policy()` reject malformed or non-object JSON with `InputError` (CLI exit `2`). Optional `attribution` metadata is ignored.
- **Identifier-safe verification SQL:** `_quote_ident()` restricts table/column identifiers to `^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*)*$` and double-quote escapes each component. Generated SQL is advisory output only, never executed. Targeted `noqa: S608` annotations document the two validated construction sites.
- **Lexer resilience:** unterminated strings, unterminated block comments, and unbalanced dollar quotes raise `SQLLexError` and become `PGP000` findings instead of silently truncating analysis.
- **Bounded output:** statements are truncated in text plan lines; SARIF regions use exact 1-based spans from the lexer.
- **Static gates:** `ruff check --select E,F,W,S,B .` and `semgrep --config p/default --error .` run on every change via `.github/workflows/ci.yml`.

## Permissions & CI
GitHub Actions uses `permissions: contents: read, security-events: write` only. No secrets, tokens, or registry credentials are consumed by the tool.

## Reporting Vulnerabilities
Report security issues privately to **Baysöz Labs <baysozlabs@proton.me>**. Include reproduction SQL/catalog, CLI flags, observed behavior, and expected behavior. Do not open public issues for suspected vulnerabilities until acknowledged.

## Supported Versions
| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

---
Baysöz Labs <baysozlabs@proton.me>
