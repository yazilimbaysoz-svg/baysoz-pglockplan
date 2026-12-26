"""Strict offline JSON loaders for catalog snapshots and policy overrides.

Rejects unknown keys and non-finite numeric values so CI gates never interpret
malformed inputs as an empty, passing catalog.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from .analyzer import Policy
from .model import ActiveSession, CatalogSnapshot, TableCatalog

CATALOG_KEYS = {
    "tables",
    "sessions",
    "settings",
    "default_lock_timeout_ms",
    "default_statement_timeout_ms",
    "idle_in_transaction_limit_s",
    "concurrent_index_build_rows_per_second",
    "rewrite_rows_per_second",
    "attribution",
}
TABLE_KEYS = {"rows", "size_bytes", "indexes", "constraints", "columns", "partitions"}
SESSION_KEYS = {
    "session_id",
    "held_modes",
    "lock_mode",
    "relation",
    "age_seconds",
    "idle_in_transaction",
    "wait_mode",
    "waiting_for",
    "statement",
}
POLICY_KEYS = {
    "max_lock_wait_s",
    "large_table_rows",
    "idle_in_transaction_limit_s",
    "require_lock_timeout",
    "require_statement_timeout",
    "require_verification",
    "allow_destructive_with_gate",
    "attribution",
}


class InputError(ValueError):
    """Raised for invalid catalog, policy, or session input."""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InputError(f"cannot read JSON {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise InputError(f"JSON root in {path} must be an object")
    return data


def _number(value: Any, label: str, minimum: float = 0.0) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputError(f"{label} must be a number")
    result = float(value)
    if not math.isfinite(result) or result < minimum:
        raise InputError(f"{label} must be finite and >= {minimum}")
    return result


def load_catalog(path: Path | None) -> CatalogSnapshot:
    if path is None:
        return CatalogSnapshot()
    obj = _read_json(path)
    unknown = set(obj) - CATALOG_KEYS
    if unknown:
        raise InputError(f"unknown catalog keys: {sorted(unknown)}")
    tables: dict[str, TableCatalog] = {}
    for name, raw in obj.get("tables", {}).items():
        if not isinstance(name, str) or not isinstance(raw, dict):
            raise InputError("catalog.tables entries must be objects keyed by table name")
        extra = set(raw) - TABLE_KEYS
        if extra:
            raise InputError(f"unknown keys in table {name}: {sorted(extra)}")
        indexes = raw.get("indexes", [])
        constraints = raw.get("constraints", [])
        columns = raw.get("columns", {})
        if not (
            isinstance(indexes, list)
            and isinstance(constraints, list)
            and isinstance(columns, dict)
        ):
            raise InputError(f"table {name}: indexes/constraints must be arrays, columns an object")
        tables[name] = TableCatalog(
            name=name,
            rows=int(_number(raw.get("rows", 0), f"tables.{name}.rows")),
            size_bytes=int(_number(raw.get("size_bytes", 0), f"tables.{name}.size_bytes")),
            indexes=tuple(i for i in indexes if isinstance(i, dict)),
            constraints=tuple(c for c in constraints if isinstance(c, dict)),
            columns={str(k): str(v) for k, v in columns.items()},
            partitions=int(_number(raw.get("partitions", 0), f"tables.{name}.partitions")),
        )
    sessions: list[ActiveSession] = []
    for raw in obj.get("sessions", []):
        if not isinstance(raw, dict):
            raise InputError("catalog.sessions entries must be objects")
        extra = set(raw) - SESSION_KEYS
        if extra:
            raise InputError(f"unknown keys in session: {sorted(extra)}")
        sid = raw.get("session_id")
        if not isinstance(sid, str) or not sid:
            raise InputError("session.session_id must be a non-empty string")
        sessions.append(
            ActiveSession(
                session_id=sid,
                held_modes=tuple(str(x) for x in raw.get("held_modes", ())),
                lock_mode=str(raw.get("lock_mode", "ACCESS SHARE")),
                relation=raw.get("relation"),
                age_seconds=_number(raw.get("age_seconds", 0.0), "session.age_seconds"),
                idle_in_transaction=bool(raw.get("idle_in_transaction", False)),
                wait_mode=raw.get("wait_mode"),
                waiting_for=raw.get("waiting_for"),
                statement=raw.get("statement"),
            )
        )
    settings = obj.get("settings", {})
    if not isinstance(settings, dict):
        raise InputError("catalog.settings must be an object")
    return CatalogSnapshot(
        tables=tables,
        sessions=tuple(sessions),
        settings={str(k): str(v) for k, v in settings.items()},
        default_lock_timeout_ms=int(
            _number(obj.get("default_lock_timeout_ms", 0), "default_lock_timeout_ms")
        ),
        default_statement_timeout_ms=int(
            _number(obj.get("default_statement_timeout_ms", 0), "default_statement_timeout_ms")
        ),
        idle_in_transaction_limit_s=_number(
            obj.get("idle_in_transaction_limit_s", 30.0), "idle_in_transaction_limit_s"
        ),
        concurrent_index_build_rows_per_second=_number(
            obj.get("concurrent_index_build_rows_per_second", 250_000.0),
            "concurrent_index_build_rows_per_second",
            minimum=1.0,
        ),
        rewrite_rows_per_second=_number(
            obj.get("rewrite_rows_per_second", 80_000.0),
            "rewrite_rows_per_second",
            minimum=1.0,
        ),
    )


def load_policy(path: Path | None) -> Policy:
    if path is None:
        return Policy()
    obj = _read_json(path)
    unknown = set(obj) - POLICY_KEYS
    if unknown:
        raise InputError(f"unknown policy keys: {sorted(unknown)}")
    return Policy(
        max_lock_wait_s=_number(obj.get("max_lock_wait_s", 5.0), "max_lock_wait_s"),
        large_table_rows=int(_number(obj.get("large_table_rows", 100_000), "large_table_rows")),
        idle_in_transaction_limit_s=_number(
            obj.get("idle_in_transaction_limit_s", 30.0), "idle_in_transaction_limit_s"
        ),
        require_lock_timeout=bool(obj.get("require_lock_timeout", True)),
        require_statement_timeout=bool(obj.get("require_statement_timeout", True)),
        require_verification=bool(obj.get("require_verification", True)),
        allow_destructive_with_gate=bool(obj.get("allow_destructive_with_gate", True)),
    )


SESSION_ALIASES = {
    "id": "session_id",
    "lock": "lock_mode",
    "age": "age_seconds",
    "idle": "idle_in_transaction",
}


def parse_session_spec(spec: str) -> ActiveSession:
    raw = dict(part.split("=", 1) for part in spec.split(",") if "=" in part)
    fields = {SESSION_ALIASES.get(k, k): v for k, v in raw.items()}
    unknown = set(fields) - SESSION_KEYS
    if unknown:
        raise InputError(f"unknown --session keys: {sorted(unknown)}")
    sid = fields.get("session_id")
    if not sid:
        raise InputError("--session requires id=<name>")
    try:
        age = float(fields.get("age_seconds", 0))
    except ValueError as exc:
        raise InputError("session age must be a number") from exc
    return ActiveSession(
        session_id=sid,
        held_modes=tuple(fields["held_modes"].split("|")) if "held_modes" in fields else (),
        lock_mode=fields.get("lock_mode", "ACCESS SHARE"),
        relation=fields.get("relation"),
        age_seconds=_number(age, "session age"),
        idle_in_transaction=fields.get("idle_in_transaction", "false").lower()
        in {"true", "1", "yes"},
        wait_mode=fields.get("wait_mode"),
        waiting_for=fields.get("waiting_for"),
        statement=fields.get("statement"),
    )


def collect_sql(paths: list[Path]) -> list[tuple[str, str]]:
    files: list[Path] = []
    for path in paths:
        if not path.exists():
            raise InputError(f"SQL path does not exist: {path}")
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.sql") if p.is_file()))
        else:
            files.append(path)
    if not files:
        raise InputError("no .sql files found in the provided paths")
    result: list[tuple[str, str]] = []
    for path in files:
        try:
            result.append((str(path), path.read_text(encoding="utf-8")))
        except OSError as exc:
            raise InputError(f"cannot read {path}: {exc}") from exc
    return result
