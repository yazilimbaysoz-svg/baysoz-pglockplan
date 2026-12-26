"""Lexer and statement splitter adversarial tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import pytest

from baysoz_pglockplan.lexer import SQLLexError, collect_directives, split_statements
from baysoz_pglockplan.parser import parse_statement


def test_semicolons_inside_strings_and_function_bodies_are_not_split() -> None:
    sql = """
    -- Baysöz Labs <baysozlabs@proton.me>
    SELECT 'a;b', E'c\\';d', $$ BEGIN; PERFORM 1; END $$;
    /* nested /* comment ; still comment */ */
    CREATE TABLE t (id int);
    """
    stmts = split_statements(sql, "fun.sql")
    assert len(stmts) == 2
    assert stmts[0].text.startswith("SELECT")
    assert stmts[1].text == "CREATE TABLE t (id int)"


def test_quoted_identifiers_and_escaped_quotes() -> None:
    sql = 'ALTER TABLE "public"."Odd""Table" DROP COLUMN "weird;col";'
    stmts = split_statements(sql, "quoted.sql")
    assert len(stmts) == 1
    st = parse_statement(stmts[0])
    assert st.table == 'public.Odd"Table'
    assert st.destructive
    assert st.lock_mode.name == "ACCESS_EXCLUSIVE"


def test_directives_and_precise_spans() -> None:
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
--+pglockplan: phase=contract --+pglockplan: approved_destructive=true
ALTER TABLE public.t DROP COLUMN old_col;
"""
    dirs = collect_directives(sql, "dir.sql")
    assert [(d.name, d.value, d.span.line) for d in dirs] == [
        ("transaction", "off", 1),
        ("phase", "contract", 3),
        ("approved_destructive", "true", 3),
    ]
    stmts = split_statements(sql, "dir.sql")
    assert len(stmts) == 2
    assert stmts[0].span.line == 2
    assert stmts[0].span.column == 1
    assert stmts[1].span.line == 4
    assert stmts[1].text == "ALTER TABLE public.t DROP COLUMN old_col"


def test_unterminated_literals_and_comments_raise() -> None:
    with pytest.raises(SQLLexError):
        split_statements("SELECT 'unterminated;", "bad.sql")
    with pytest.raises(SQLLexError):
        split_statements("/* outer /* inner */", "bad.sql")
    with pytest.raises(SQLLexError):
        split_statements('SELECT "unterminated;', "bad.sql")
    with pytest.raises(SQLLexError):
        split_statements("SELECT $tag$unterminated;", "bad.sql")


def test_directive_does_not_split_into_statement() -> None:
    stmts = split_statements("--+pglockplan: verify=indisvalid\nSELECT 1;", "v.sql")
    assert len(stmts) == 1
    assert stmts[0].directives[0].name == "verify"
