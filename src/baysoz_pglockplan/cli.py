"""Command-line interface for baysoz-pglockplan.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path
from typing import Sequence

from .analyzer import Policy, analyze
from .loader import InputError, collect_sql, load_catalog, load_policy, parse_session_spec
from .model import CatalogSnapshot, Severity
from .report import ATTRIBUTION, HOMEPAGE, VERSION, to_json, to_sarif, to_text

FAIL_LEVELS: dict[str, Severity] = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pglockplan",
        description=(
            "Offline PostgreSQL DDL lock-queue simulator, expand/contract release "
            "planner and deterministic CI gate."
        ),
        epilog=(
            f"Baysöz Labs <baysozlabs@proton.me> | {HOMEPAGE} | "
            "Zero network access, zero cluster connections."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"pglockplan {VERSION} — {ATTRIBUTION}",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        type=Path,
        help="SQL migration files or directories containing .sql files",
    )
    parser.add_argument(
        "--catalog",
        type=Path,
        help="Offline catalog & active-session snapshot JSON",
    )
    parser.add_argument("--policy", type=Path, help="Enforcement policy JSON")
    parser.add_argument(
        "--session",
        action="append",
        default=[],
        metavar="SPEC",
        help=(
            "Active session override: "
            "id=s1,lock=ACCESS EXCLUSIVE,relation=public.t,age=42,idle=true"
        ),
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("--output", type=Path, help="Write report to a file")
    parser.add_argument(
        "--fail-on",
        choices=("never", "low", "medium", "high", "critical"),
        default="medium",
        help="Fail with exit code 1 when a finding reaches this severity (default: medium)",
    )
    parser.add_argument("--project", default="migration", help="Project label for reports")
    parser.add_argument("--max-lock-wait-s", type=float, help="Override lock wait SLA in seconds")
    parser.add_argument("--large-table-rows", type=int, help="Override large-table row threshold")
    parser.add_argument(
        "--no-require-lock-timeout",
        action="store_true",
        help="Disable the lock_timeout preamble gate",
    )
    parser.add_argument(
        "--no-require-statement-timeout",
        action="store_true",
        help="Disable the statement_timeout preamble gate",
    )
    parser.add_argument(
        "--no-require-verification",
        action="store_true",
        help="Disable indisvalid/convalidated verification gates",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        catalog: CatalogSnapshot = load_catalog(args.catalog)
        if args.session:
            extra_sessions = tuple(parse_session_spec(s) for s in args.session)
            catalog = replace(catalog, sessions=catalog.sessions + extra_sessions)
        policy: Policy = load_policy(args.policy)
        if args.max_lock_wait_s is not None:
            policy = replace(policy, max_lock_wait_s=args.max_lock_wait_s)
        if args.large_table_rows is not None:
            policy = replace(policy, large_table_rows=args.large_table_rows)
        if args.no_require_lock_timeout:
            policy = replace(policy, require_lock_timeout=False)
        if args.no_require_statement_timeout:
            policy = replace(policy, require_statement_timeout=False)
        if args.no_require_verification:
            policy = replace(policy, require_verification=False)
        files = collect_sql(list(args.paths))
    except InputError as exc:
        print(f"pglockplan: input error: {exc}", file=sys.stderr)
        return 2

    analysis = analyze(files, catalog, policy, project=args.project)
    rendered = {
        "text": to_text,
        "json": to_json,
        "sarif": to_sarif,
    }[args.format](analysis)
    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"pglockplan: output error: {exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)
    if args.fail_on == "never":
        return 0
    threshold = FAIL_LEVELS[args.fail_on]
    return 1 if any(f.severity >= threshold for f in analysis.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
