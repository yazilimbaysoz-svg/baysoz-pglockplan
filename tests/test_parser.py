"""PostgreSQL DDL parser lock-profile accuracy tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import pytest

from baysoz_pglockplan.lexer import split_statements
from baysoz_pglockplan.model import LockMode
from baysoz_pglockplan.parser import parse_statement


@pytest.mark.parametrize(
    ("sql", "mode", "command"),
    [
        ("CREATE INDEX i ON t (a);", LockMode.SHARE, "CREATE INDEX"),
        (
            "CREATE INDEX CONCURRENTLY i ON t (a);",
            LockMode.SHARE_UPDATE_EXCLUSIVE,
            "CREATE INDEX",
        ),
        ("CREATE UNIQUE INDEX i ON t (a);", LockMode.SHARE, "CREATE INDEX"),
        ("ALTER TABLE t ADD COLUMN c int;", LockMode.ACCESS_EXCLUSIVE, "ALTER TABLE"),
        ("ALTER TABLE t DROP COLUMN c;", LockMode.ACCESS_EXCLUSIVE, "ALTER TABLE"),
        (
            "ALTER TABLE t ALTER COLUMN c TYPE bigint;",
            LockMode.ACCESS_EXCLUSIVE,
            "ALTER TABLE",
        ),
        (
            "ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES p (id);",
            LockMode.SHARE_ROW_EXCLUSIVE,
            "ALTER TABLE",
        ),
        (
            "ALTER TABLE t ADD CONSTRAINT fk FOREIGN KEY (a) REFERENCES p (id) NOT VALID;",
            LockMode.SHARE_UPDATE_EXCLUSIVE,
            "ALTER TABLE",
        ),
        (
            "ALTER TABLE t ADD CONSTRAINT ck CHECK (a > 0) NOT VALID;",
            LockMode.SHARE_UPDATE_EXCLUSIVE,
            "ALTER TABLE",
        ),
        (
            "ALTER TABLE t ADD CONSTRAINT ck CHECK (a > 0);",
            LockMode.ACCESS_EXCLUSIVE,
            "ALTER TABLE",
        ),
        (
            "ALTER TABLE t VALIDATE CONSTRAINT ck;",
            LockMode.SHARE_UPDATE_EXCLUSIVE,
            "ALTER TABLE",
        ),
        (
            "ALTER TABLE t ATTACH PARTITION p FOR VALUES IN (1);",
            LockMode.SHARE_UPDATE_EXCLUSIVE,
            "ALTER TABLE",
        ),
        (
            "CREATE TRIGGER tr AFTER INSERT ON t EXECUTE FUNCTION f();",
            LockMode.SHARE_ROW_EXCLUSIVE,
            "CREATE TRIGGER",
        ),
        ("CREATE POLICY p ON t USING (true);", LockMode.ACCESS_EXCLUSIVE, "CREATE POLICY"),
        ("CREATE TABLE t (id int);", LockMode.ACCESS_EXCLUSIVE, "CREATE TABLE"),
        ("DROP TABLE t;", LockMode.ACCESS_EXCLUSIVE, "DROP TABLE"),
        ("DROP INDEX CONCURRENTLY i;", LockMode.SHARE_UPDATE_EXCLUSIVE, "DROP INDEX"),
        ("TRUNCATE TABLE t;", LockMode.ACCESS_EXCLUSIVE, "TRUNCATE"),
        ("REINDEX CONCURRENTLY TABLE t;", LockMode.SHARE_UPDATE_EXCLUSIVE, "REINDEX"),
        ("REINDEX TABLE t;", LockMode.SHARE, "REINDEX"),
        ("VACUUM FULL t;", LockMode.ACCESS_EXCLUSIVE, "VACUUM"),
        ("VACUUM t;", LockMode.SHARE_UPDATE_EXCLUSIVE, "VACUUM"),
        ("CLUSTER t;", LockMode.ACCESS_EXCLUSIVE, "CLUSTER"),
        (
            "REFRESH MATERIALIZED VIEW CONCURRENTLY mv;",
            LockMode.SHARE_UPDATE_EXCLUSIVE,
            "REFRESH MATERIALIZED VIEW",
        ),
        ("LOCK TABLE t IN SHARE MODE;", LockMode.SHARE, "LOCK TABLE"),
        ("SELECT * FROM t;", LockMode.ACCESS_SHARE, "SELECT"),
        ("SELECT * FROM t FOR UPDATE;", LockMode.ROW_SHARE, "SELECT"),
        ("UPDATE t SET a = 1;", LockMode.ROW_EXCLUSIVE, "UPDATE"),
        ("INSERT INTO t VALUES (1);", LockMode.ROW_EXCLUSIVE, "INSERT"),
        ("ANALYZE t;", LockMode.SHARE_UPDATE_EXCLUSIVE, "ANALYZE"),
    ],
)
def test_documented_lock_levels(sql: str, mode: LockMode, command: str) -> None:
    st = parse_statement(split_statements(sql, "p.sql")[0])
    assert st.lock_mode == mode
    assert st.command == command


def test_volatile_vs_stable_default() -> None:
    volatile = parse_statement(
        split_statements("ALTER TABLE t ADD COLUMN c uuid DEFAULT gen_random_uuid();", "p.sql")[0]
    )
    stable = parse_statement(
        split_statements("ALTER TABLE t ADD COLUMN c int DEFAULT 0;", "p.sql")[0]
    )
    assert volatile.volatile_default and volatile.rewrite
    assert not stable.volatile_default and not stable.rewrite


def test_non_transactional_commands() -> None:
    for sql in (
        "CREATE INDEX CONCURRENTLY i ON t (a);",
        "DROP INDEX CONCURRENTLY i;",
        "REINDEX CONCURRENTLY TABLE t;",
        "VACUUM t;",
        "CLUSTER t;",
        "REFRESH MATERIALIZED VIEW CONCURRENTLY mv;",
    ):
        st = parse_statement(split_statements(sql, "p.sql")[0])
        assert st.non_transactional, sql


def test_config_directives_and_transaction_control() -> None:
    st = parse_statement(split_statements("SET LOCAL lock_timeout = '2s';", "p.sql")[0])
    assert st.set_name == "lock_timeout"
    assert st.set_value == "2s"
    assert parse_statement(split_statements("BEGIN;", "p.sql")[0]).transaction_control == "BEGIN"
    assert parse_statement(split_statements("COMMIT;", "p.sql")[0]).transaction_control == "COMMIT"


def test_unknown_ddl_has_no_fabricated_lock() -> None:
    lexed = split_statements("CREATE ACCESS METHOD am TYPE INDEX HANDLER h;", "p.sql")[0]
    st = parse_statement(lexed)
    assert st.lock_mode is None
    assert st.kind == "unknown"


def test_verification_query_recognized() -> None:
    st = parse_statement(
        split_statements(
            "SELECT c.relname, i.indisvalid FROM pg_index i "
            "JOIN pg_class c ON c.oid = i.indexrelid WHERE NOT i.indisvalid;",
            "p.sql",
        )[0]
    )
    assert st.kind == "verification"
    assert st.lock_mode == LockMode.ACCESS_SHARE
