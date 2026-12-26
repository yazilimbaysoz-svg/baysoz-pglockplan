"""Deterministic PostgreSQL DDL statement parser.

Produces typed Statement records with PostgreSQL-documented lock levels.
Statements whose lock level is not documented here are deliberately left with
``lock_mode=None`` and reported as UNKNOWN rather than assigned a guessed lock.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re

from .locks import parse_lock_mode
from .model import LockMode, Statement, Token

VOLATILE_DEFAULT_RE = re.compile(
    r"\b(?:RANDOM|GEN_RANDOM_UUID|CLOCK_TIMESTAMP|TIMEOFDAY|NOW|CURRENT_TIMESTAMP|"
    r"CURRENT_DATE|UUID_GENERATE_V4|NEXTVAL)\s*\(",
    re.IGNORECASE,
)


def _kw(tokens: tuple[Token, ...], idx: int, word: str) -> bool:
    return idx < len(tokens) and tokens[idx].upper == word


def _has(tokens: tuple[Token, ...], word: str, start: int = 0) -> bool:
    return any(t.upper == word for t in tokens[start:])


def _find(tokens: tuple[Token, ...], word: str, start: int = 0) -> int:
    for i in range(start, len(tokens)):
        if tokens[i].upper == word:
            return i
    return -1


def _unquote(token: Token) -> str:
    if token.kind == "ident" and token.value.startswith('"'):
        return token.value[1:-1].replace('""', '"')
    return token.value


def _qualified_name(tokens: tuple[Token, ...], idx: int) -> tuple[str | None, int]:
    if idx >= len(tokens) or tokens[idx].kind != "ident" or tokens[idx].upper in {
        "ONLY",
        "IF",
        "TABLE",
        "INDEX",
        "CONSTRAINT",
        "ON",
    }:
        return None, idx
    parts = [_unquote(tokens[idx])]
    idx += 1
    while (
        idx + 1 < len(tokens)
        and tokens[idx].value == "."
        and tokens[idx + 1].kind == "ident"
    ):
        parts.append(_unquote(tokens[idx + 1]))
        idx += 2
    return ".".join(parts), idx


def _is_ddl_verb(verb: str) -> bool:
    return verb in {
        "CREATE",
        "ALTER",
        "DROP",
        "TRUNCATE",
        "REINDEX",
        "VACUUM",
        "CLUSTER",
        "REFRESH",
        "LOCK",
        "COMMENT",
        "GRANT",
        "REVOKE",
        "ANALYZE",
        "DO",
    }


def _is_verification_sql(text: str) -> bool:
    low = text.lower()
    return ("pg_index" in low and "indisvalid" in low) or (
        "pg_constraint" in low and "convalidated" in low
    )


def _parse_set(st: Statement, tokens: tuple[Token, ...]) -> None:
    st.command = "SET"
    st.kind = "config"
    i = 1
    if i < len(tokens) and tokens[i].upper in {"LOCAL", "SESSION"}:
        i += 1
    if _kw(tokens, i, "TRANSACTION"):
        i += 1
        while i < len(tokens) and tokens[i].upper not in {"ISOLATION", "READ", "DEFERRABLE", "NOT"}:
            i += 1
        if i < len(tokens) and tokens[i].upper == "ISOLATION":
            st.set_name = "transaction_isolation"
        elif i < len(tokens) and tokens[i].upper == "READ":
            st.set_name = "default_transaction_read_only"
        else:
            st.set_name = "transaction_mode"
        st.set_value = " ".join(t.value for t in tokens[i:]).lower()
        return
    if _kw(tokens, i, "ROLE") or _kw(tokens, i, "SESSION"):
        return
    name_parts: list[str] = []
    while i < len(tokens) and (tokens[i].kind in {"ident", "op"} and tokens[i].value != "="):
        if tokens[i].upper == "TO":
            i += 1
            break
        name_parts.append(tokens[i].value)
        i += 1
    st.set_name = "".join(name_parts).lower()
    value_parts: list[str] = []
    for t in tokens[i:]:
        if t.value in {"=", "TO"}:
            continue
        if t.upper == "FROM" and value_parts:
            break
        value_parts.append(t.value)
    st.set_value = " ".join(value_parts).strip().lower().strip("'")


def _parse_create(st: Statement, tokens: tuple[Token, ...]) -> None:
    i = 1
    unique = False
    materialized = False
    if _kw(tokens, i, "UNIQUE"):
        unique = True
        i += 1
    if _kw(tokens, i, "MATERIALIZED"):
        materialized = True
        i += 1
    if _kw(tokens, i, "OR") and _kw(tokens, i + 1, "REPLACE"):
        i += 2

    if _kw(tokens, i, "INDEX"):
        i += 1
        st.command = "CREATE INDEX"
        st.kind = "index"
        if _kw(tokens, i, "CONCURRENTLY"):
            st.concurrently = True
            i += 1
        if _kw(tokens, i, "IF") and _kw(tokens, i + 1, "NOT") and _kw(tokens, i + 2, "EXISTS"):
            st.if_not_exists = True
            i += 3
        name, i = _qualified_name(tokens, i)
        st.index = name
        if _kw(tokens, i, "ON"):
            i += 1
            if _kw(tokens, i, "ONLY"):
                i += 1
            table, _ = _qualified_name(tokens, i)
            st.table = table
        st.objects = tuple(x for x in (st.table, st.index) if x)
        st.lock_mode = (
            LockMode.SHARE_UPDATE_EXCLUSIVE if st.concurrently else LockMode.SHARE
        )
        st.non_transactional = st.concurrently
        st.verification_query = (
            "SELECT c.relname, i.indisvalid FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indexrelid "
            "WHERE NOT i.indisvalid;"
            if st.concurrently
            else None
        )
        return

    if _kw(tokens, i, "TABLE") or (unique and _kw(tokens, i, "INDEX")):
        if _kw(tokens, i, "UNIQUE"):
            unique = True
            i += 1
        st.command = "CREATE TABLE"
        st.kind = "table"
        i += 1
        if _kw(tokens, i, "IF") and _kw(tokens, i + 1, "NOT") and _kw(tokens, i + 2, "EXISTS"):
            st.if_not_exists = True
            i += 3
        name, _ = _qualified_name(tokens, i)
        st.table = name
        st.objects = (name,) if name else ()
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        return

    if _kw(tokens, i, "TRIGGER"):
        st.command = "CREATE TRIGGER"
        st.kind = "trigger"
        on = _find(tokens, "ON", i)
        table, _ = _qualified_name(tokens, on + 1)
        st.table = table
        st.objects = (table,) if table else ()
        st.lock_mode = LockMode.SHARE_ROW_EXCLUSIVE
        return

    if _kw(tokens, i, "POLICY"):
        st.command = "CREATE POLICY"
        st.kind = "policy"
        on = _find(tokens, "ON", i)
        table, _ = _qualified_name(tokens, on + 1)
        st.table = table
        st.objects = (table,) if table else ()
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        return

    if _kw(tokens, i, "MATERIALIZED") or materialized:
        if _kw(tokens, i, "MATERIALIZED"):
            i += 1
        st.command = "CREATE MATERIALIZED VIEW"
        st.kind = "view"
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        return

    if _kw(tokens, i, "VIEW"):
        st.command = "CREATE VIEW"
        st.kind = "view"
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        st.objects = tuple(
            m for m in re.findall(r"\bAS\b", st.text.upper())
        ) or ()
        return

    st.command = " ".join(t.upper for t in tokens[: min(i + 2, len(tokens))])
    st.kind = "unknown"
    if _is_verification_sql(st.text):
        st.kind = "verification"
        st.verification_query = st.text
        st.lock_mode = LockMode.ACCESS_SHARE


def _parse_alter_table(st: Statement, tokens: tuple[Token, ...]) -> None:
    i = 2
    if _kw(tokens, i, "ONLY"):
        i += 1
    if _kw(tokens, i, "IF") and _kw(tokens, i + 1, "EXISTS"):
        i += 2
    table, i = _qualified_name(tokens, i)
    st.table = table
    st.objects = (table,) if table else ()
    if i >= len(tokens):
        return
    verb = tokens[i].upper
    if verb == "ADD":
        # Locate the top-level action keyword, skipping parenthesized column
        # definition lists and IF NOT EXISTS.
        j = i + 1
        if _kw(tokens, j, "COLUMN"):
            j += 1
        if _kw(tokens, j, "IF") and _kw(tokens, j + 1, "NOT") and _kw(tokens, j + 2, "EXISTS"):
            st.if_not_exists = True
            j += 3
        if _kw(tokens, j, "CONSTRAINT"):
            j += 1
            cname, j = _qualified_name(tokens, j)
            st.constraint = cname
        if _kw(tokens, j, "PRIMARY") or _kw(tokens, j, "UNIQUE") or _kw(tokens, j, "EXCLUDE"):
            st.subcommand = "ADD " + tokens[j].upper + (" KEY" if _kw(tokens, j, "PRIMARY") else "")
            st.lock_mode = LockMode.ACCESS_EXCLUSIVE
            st.rewrite = True
            return
        if _kw(tokens, j, "FOREIGN"):
            st.subcommand = "ADD FOREIGN KEY"
            st.lock_mode = (
                LockMode.SHARE_UPDATE_EXCLUSIVE if st.not_valid else LockMode.SHARE_ROW_EXCLUSIVE
            )
            return
        if _kw(tokens, j, "CHECK"):
            st.subcommand = "ADD CHECK"
            st.lock_mode = (
                LockMode.SHARE_UPDATE_EXCLUSIVE if st.not_valid else LockMode.ACCESS_EXCLUSIVE
            )
            return
        st.subcommand = "ADD COLUMN"
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        default_idx = _find(tokens, "DEFAULT", j)
        if default_idx != -1:
            tail = " ".join(t.value for t in tokens[default_idx + 1 : default_idx + 12])
            st.volatile_default = bool(VOLATILE_DEFAULT_RE.search(tail))
            st.rewrite = st.volatile_default
        return

    if verb == "DROP":
        j = i + 1
        if _kw(tokens, j, "CONSTRAINT"):
            st.subcommand = "DROP CONSTRAINT"
        elif _kw(tokens, j, "COLUMN"):
            st.subcommand = "DROP COLUMN"
        else:
            st.subcommand = "DROP " + tokens[j].upper if j < len(tokens) else "DROP"
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        st.destructive = True
        return

    if verb == "ALTER" and _kw(tokens, i + 1, "COLUMN"):
        j = i + 2
        st.subcommand = "ALTER COLUMN"
        while j < len(tokens) and tokens[j].value != "." and j < len(tokens) - 1:
            if _kw(tokens, j, "TYPE") or (
                _kw(tokens, j, "SET") and _kw(tokens, j + 1, "DATA") and _kw(tokens, j + 2, "TYPE")
            ):
                st.subcommand = "ALTER COLUMN TYPE"
                st.lock_mode = LockMode.ACCESS_EXCLUSIVE
                st.rewrite = True
                return
            if _kw(tokens, j, "SET") and _kw(tokens, j + 1, "NOT") and _kw(tokens, j + 2, "NULL"):
                st.subcommand = "SET NOT NULL"
                st.lock_mode = LockMode.ACCESS_EXCLUSIVE
                return
            if _kw(tokens, j, "DROP") and _kw(tokens, j + 1, "NOT") and _kw(tokens, j + 2, "NULL"):
                st.subcommand = "DROP NOT NULL"
                st.lock_mode = LockMode.ACCESS_EXCLUSIVE
                return
            j += 1
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        return

    if verb == "VALIDATE" and _kw(tokens, i + 1, "CONSTRAINT"):
        st.subcommand = "VALIDATE CONSTRAINT"
        st.validate_constraint = True
        j = i + 2
        cname, _ = _qualified_name(tokens, j)
        st.constraint = cname
        st.lock_mode = LockMode.SHARE_UPDATE_EXCLUSIVE
        return

    if verb == "ATTACH" and _kw(tokens, i + 1, "PARTITION"):
        st.subcommand = "ATTACH PARTITION"
        st.lock_mode = LockMode.SHARE_UPDATE_EXCLUSIVE
        return

    if verb == "DETACH" and _kw(tokens, i + 1, "PARTITION"):
        st.subcommand = "DETACH PARTITION"
        st.concurrently = _has(tokens, "CONCURRENTLY", i)
        st.lock_mode = (
            LockMode.SHARE_UPDATE_EXCLUSIVE if st.concurrently else LockMode.ACCESS_EXCLUSIVE
        )
        st.non_transactional = st.concurrently
        return

    if verb in {"ENABLE", "DISABLE"}:
        st.subcommand = f"{verb} " + (tokens[i + 1].upper if i + 1 < len(tokens) else "")
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        return

    if verb in {"RENAME", "SET", "RESET", "OWNER", "INHERIT", "NO", "OF"}:
        st.subcommand = " ".join(t.upper for t in tokens[i : i + 3])
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        return

    st.subcommand = verb


def _parse_drop(st: Statement, tokens: tuple[Token, ...]) -> None:
    i = 1
    if _kw(tokens, i, "TABLE"):
        st.command = "DROP TABLE"
        st.kind = "table"
        st.destructive = True
        i += 1
    elif _kw(tokens, i, "INDEX"):
        st.command = "DROP INDEX"
        st.kind = "index"
        i += 1
        if _kw(tokens, i, "CONCURRENTLY"):
            st.concurrently = True
            st.non_transactional = True
            i += 1
    elif _kw(tokens, i, "SCHEMA"):
        st.command = "DROP SCHEMA"
        st.kind = "schema"
        st.destructive = True
        i += 1
    elif _kw(tokens, i, "TRIGGER"):
        st.command = "DROP TRIGGER"
        st.kind = "trigger"
        i += 1
    elif _kw(tokens, i, "POLICY"):
        st.command = "DROP POLICY"
        st.kind = "policy"
        i += 1
    elif _kw(tokens, i, "VIEW") or _kw(tokens, i, "MATERIALIZED"):
        st.command = "DROP VIEW"
        st.kind = "view"
        i += 1
    else:
        st.command = "DROP " + (tokens[i].upper if i < len(tokens) else "UNKNOWN")
        st.kind = "other"
        return
    if _kw(tokens, i, "IF") and _kw(tokens, i + 1, "EXISTS"):
        i += 2
    names: list[str] = []
    while i < len(tokens):
        name, nxt = _qualified_name(tokens, i)
        if name and name.upper() not in {"CASCADE", "RESTRICT", "ON", "IN"}:
            names.append(name)
            i = nxt
        else:
            i += 1
    st.objects = tuple(dict.fromkeys(names))
    if st.objects:
        st.table = st.objects[0]
        st.index = st.objects[0] if st.kind == "index" else None
    st.lock_mode = LockMode.SHARE_UPDATE_EXCLUSIVE if st.concurrently else LockMode.ACCESS_EXCLUSIVE


def _parse_select_dml(st: Statement, tokens: tuple[Token, ...]) -> None:
    verb = tokens[0].upper
    if verb == "SELECT":
        st.command = "SELECT"
        st.kind = "query"
        st.lock_mode = LockMode.ACCESS_SHARE
        from_idx = _find(tokens, "FROM")
        if from_idx != -1:
            table, _ = _qualified_name(tokens, from_idx + 1)
            st.table = table
            st.objects = (table,) if table else ()
        for row_mode in ("FOR UPDATE", "FOR NO KEY UPDATE", "FOR SHARE", "FOR KEY SHARE"):
            parts = row_mode.split()
            for k in range(len(tokens) - len(parts) + 1):
                if all(tokens[k + p].upper == parts[p] for p in range(len(parts))):
                    st.subcommand = row_mode
                    st.lock_mode = LockMode.ROW_SHARE
                    return
        return
    if verb in {"INSERT", "UPDATE", "DELETE", "MERGE"}:
        st.command = verb
        st.kind = "dml"
        st.lock_mode = LockMode.ROW_EXCLUSIVE
        kw = "INTO" if verb == "INSERT" else verb
        idx = _find(tokens, kw, 1)
        if idx != -1:
            table, _ = _qualified_name(tokens, idx + 1)
            st.table = table
            st.objects = (table,) if table else ()
        return


def parse_statement(lexed: Statement) -> Statement:
    tokens = lexed.tokens
    if not tokens:
        return lexed
    verb = tokens[0].upper
    st = Statement(
        text=lexed.text,
        span=lexed.span,
        tokens=tokens,
        directives=lexed.directives,
    )
    for d in lexed.directives:
        if d.name == "not_valid":
            st.not_valid = d.value in {"true", "1", "yes", "on"}
    for i in range(len(tokens) - 1):
        if tokens[i].upper == "NOT" and tokens[i + 1].upper == "VALID":
            st.not_valid = True
            break

    if verb in {"BEGIN", "START"}:
        st.command = "BEGIN"
        st.kind = "transaction"
        st.transaction_control = "BEGIN"
        return st
    if verb in {"COMMIT", "END", "ROLLBACK"}:
        st.command = verb
        st.kind = "transaction"
        st.transaction_control = verb
        return st
    if verb in {"SAVEPOINT", "RELEASE", "ROLLBACK"} and verb == "SAVEPOINT":
        st.command = "SAVEPOINT"
        st.kind = "transaction"
        return st
    if verb == "SET":
        _parse_set(st, tokens)
        return st
    if verb == "RESET" and len(tokens) > 1:
        st.command = "RESET"
        st.kind = "config"
        st.set_name = tokens[1].value.lower()
        st.set_value = "default"
        return st

    if verb == "CREATE":
        _parse_create(st, tokens)
    elif verb == "ALTER" and _kw(tokens, 1, "TABLE"):
        st.command = "ALTER TABLE"
        st.kind = "alter"
        _parse_alter_table(st, tokens)
    elif verb == "DROP":
        _parse_drop(st, tokens)
    elif verb == "TRUNCATE":
        st.command = "TRUNCATE"
        st.kind = "table"
        st.destructive = True
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
        i = 1
        if _kw(tokens, i, "TABLE"):
            i += 1
        name, _ = _qualified_name(tokens, i)
        st.table = name
        st.objects = (name,) if name else ()
    elif verb == "LOCK" and _kw(tokens, 1, "TABLE"):
        st.command = "LOCK TABLE"
        st.kind = "lock"
        mode_idx = _find(tokens, "IN")
        if mode_idx != -1:
            mode_words: list[str] = []
            for t in tokens[mode_idx + 1 :]:
                if t.upper == "MODE":
                    break
                mode_words.append(t.value)
            st.lock_mode = parse_lock_mode(" ".join(mode_words))
        name, _ = _qualified_name(tokens, 2)
        st.table = name
        st.objects = (name,) if name else ()
    elif verb == "REINDEX":
        st.command = "REINDEX"
        st.kind = "index"
        st.concurrently = _has(tokens, "CONCURRENTLY")
        st.non_transactional = st.concurrently
        st.lock_mode = (
            LockMode.SHARE_UPDATE_EXCLUSIVE if st.concurrently else LockMode.SHARE
        )
    elif verb == "VACUUM":
        st.command = "VACUUM"
        st.kind = "maintenance"
        st.non_transactional = True
        st.lock_mode = (
            LockMode.ACCESS_EXCLUSIVE if _has(tokens, "FULL") else LockMode.SHARE_UPDATE_EXCLUSIVE
        )
    elif verb == "CLUSTER":
        st.command = "CLUSTER"
        st.kind = "maintenance"
        st.non_transactional = True
        st.lock_mode = LockMode.ACCESS_EXCLUSIVE
    elif verb == "REFRESH" and _has(tokens, "MATERIALIZED"):
        st.command = "REFRESH MATERIALIZED VIEW"
        st.kind = "view"
        st.concurrently = _has(tokens, "CONCURRENTLY")
        st.non_transactional = st.concurrently
        st.lock_mode = (
            LockMode.SHARE_UPDATE_EXCLUSIVE if st.concurrently else LockMode.ACCESS_EXCLUSIVE
        )
    elif verb == "ANALYZE":
        st.command = "ANALYZE"
        st.kind = "maintenance"
        st.lock_mode = LockMode.SHARE_UPDATE_EXCLUSIVE
    else:
        _parse_select_dml(st, tokens)
        if st.kind == "query" and _is_verification_sql(st.text):
            st.kind = "verification"
            st.verification_query = st.text
        if st.kind == "unknown":
            st.command = verb
            st.kind = "other" if not _is_ddl_verb(verb) else "unknown"
            if _is_verification_sql(st.text):
                st.kind = "verification"
                st.verification_query = st.text
                st.lock_mode = LockMode.ACCESS_SHARE
    return st
