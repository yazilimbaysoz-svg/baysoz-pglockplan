"""PostgreSQL-aware SQL lexer and statement splitter.

Handles nested block comments, standard and escape strings, dollar-quoted
bodies, quoted identifiers, and `--+pglockplan:` directive comments without
splitting on semicolons inside quoted literals or function bodies.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import Directive, Span, Token

IDENT_RE = re.compile(r"[A-Za-z_\u0080-\uffff][A-Za-z0-9_$\u0080-\uffff]*")
NUM_RE = re.compile(r"(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?")
DOLLAR_TAG_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")
DIRECTIVE_RE = re.compile(r"--\+pglockplan:\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*([^\s]+))?")


@dataclass(frozen=True, slots=True)
class LexedStatement:
    text: str
    span: Span
    tokens: tuple[Token, ...]
    directives: tuple[Directive, ...]


class SQLLexError(ValueError):
    """Raised when a SQL input has an unterminated literal or comment."""


def _position(text: str, idx: int) -> tuple[int, int]:
    line = text.count("\n", 0, idx) + 1
    last_nl = text.rfind("\n", 0, idx)
    col = idx - last_nl
    return line, col


def _span(text: str, origin: str, start: int, end: int) -> Span:
    sl, sc = _position(text, start)
    el, ec = _position(text, end)
    return Span(origin, sl, sc, el, ec)


def tokenize(sql: str, origin: str = "<input>") -> tuple[Token, ...]:
    tokens: list[Token] = []
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
            continue
        line, col = _position(sql, i)
        span = Span(origin, line, col, line, col)

        if sql.startswith("--", i):
            end = sql.find("\n", i)
            i = n if end == -1 else end
            continue
        if sql.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql.startswith("/*", i):
                    depth += 1
                    i += 2
                elif sql.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth:
                raise SQLLexError(f"unterminated block comment at {origin}:{line}:{col}")
            continue
        if DIRECTIVE_RE.match(sql, i):
            end = sql.find("\n", i)
            i = n if end == -1 else end
            continue

        if ch == "'" or (
            ch in "eEuU"
            and i + 1 < n
            and sql[i + 1] == "'"
            and (i == 0 or not (sql[i - 1].isalnum() or sql[i - 1] == "_"))
        ):
            start = i
            escape = ch in "eE"
            i += 2 if escape else 1
            while i < n:
                if escape and sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise SQLLexError(f"unterminated string literal at {origin}:{line}:{col}")
            tokens.append(Token("string", sql[start:i], "STRING", span))
            continue

        if ch == '"':
            start = i
            i += 1
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            else:
                raise SQLLexError(f"unterminated quoted identifier at {origin}:{line}:{col}")
            tokens.append(Token("ident", sql[start:i], sql[start:i].upper(), span))
            continue

        if ch == "$":
            tag = DOLLAR_TAG_RE.match(sql, i)
            if tag:
                start = i
                delimiter = tag.group(0)
                i = tag.end()
                close = sql.find(delimiter, i)
                if close == -1:
                    raise SQLLexError(
                        f"unterminated dollar-quoted string at {origin}:{line}:{col}"
                    )
                i = close + len(delimiter)
                tokens.append(Token("string", sql[start:i], "STRING", span))
                continue

        m = IDENT_RE.match(sql, i)
        if m:
            val = m.group(0)
            tokens.append(Token("ident", val, val.upper(), span))
            i = m.end()
            continue

        m = NUM_RE.match(sql, i)
        if m:
            val = m.group(0)
            tokens.append(Token("number", val, "NUMBER", span))
            i = m.end()
            continue

        if sql.startswith("::", i):
            tokens.append(Token("op", "::", "::", span))
            i += 2
            continue

        if ch in "();,.=+-*/<>![]:@#|&^%~?":
            tokens.append(Token("op", ch, ch, span))
            i += 1
            continue

        raise SQLLexError(f"unexpected character {ch!r} at {origin}:{line}:{col}")
    return tuple(tokens)


def _abs_offset(text: str, line: int, col: int) -> int:
    offset = 0
    for _ in range(line - 1):
        nl = text.find("\n", offset)
        if nl == -1:
            return len(text)
        offset = nl + 1
    return min(len(text), offset + col - 1)


def collect_directives(sql: str, origin: str) -> list[Directive]:
    return [d for _, d in _directives(sql, origin)]


def _directives(sql: str, origin: str) -> list[tuple[int, Directive]]:
    found: list[tuple[int, Directive]] = []
    for match in DIRECTIVE_RE.finditer(sql):
        line, col = _position(sql, match.start())
        found.append(
            (
                match.start(),
                Directive(
                    name=match.group(1).lower(),
                    value=(match.group(2) or "true").strip().strip("'\"").lower(),
                    span=Span(origin, line, col, line, col + len(match.group(0))),
                ),
            )
        )
    return found


def split_statements(sql: str, origin: str = "<input>") -> tuple[LexedStatement, ...]:
    """Split SQL text into statements while collecting directive comments."""
    directives = _directives(sql, origin)
    chunks: list[tuple[int, int]] = []
    i = 0
    start = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if sql.startswith("--", i):
            end = sql.find("\n", i)
            i = n if end == -1 else end
            continue
        if sql.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth > 0:
                if sql.startswith("/*", i):
                    depth += 1
                    i += 2
                elif sql.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue
        if ch == "'" or (
            ch in "eEuU"
            and i + 1 < n
            and sql[i + 1] == "'"
            and (i == 0 or not (sql[i - 1].isalnum() or sql[i - 1] == "_"))
        ):
            escape = ch in "eE"
            i += 2 if escape else 1
            while i < n:
                if escape and sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == '"':
            i += 1
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            continue
        if ch == "$":
            tag = DOLLAR_TAG_RE.match(sql, i)
            if tag:
                delimiter = tag.group(0)
                close = sql.find(delimiter, tag.end())
                i = n if close == -1 else close + len(delimiter)
                continue
        if ch == ";":
            chunks.append((start, i))
            start = i + 1
            i += 1
            continue
        i += 1
    chunks.append((start, n))

    result: list[LexedStatement] = []
    for lo, hi in chunks:
        chunk = sql[lo:hi]
        try:
            tokens = tokenize(chunk, origin)
        except SQLLexError as exc:
            raise SQLLexError(f"{exc} (statement at line {_position(sql, lo)[0]})") from exc
        if not tokens:
            continue
        base_line, base_col = _position(sql, lo)
        first = tokens[0].span
        last = tokens[-1].span
        start_line = base_line + first.line - 1
        start_col = (base_col + first.column - 1) if first.line == 1 else first.column
        end_line = base_line + last.line - 1
        end_col = (
            (base_col + last.column - 1) if last.line == 1 else last.column
        ) + len(tokens[-1].value)
        span = Span(origin, start_line, start_col, end_line, end_col)
        code_start = _abs_offset(sql, start_line, start_col)
        code_end = _abs_offset(sql, end_line, end_col)
        stmts = tuple(d for pos, d in directives if lo <= pos < hi)
        result.append(LexedStatement(sql[code_start:code_end].strip(), span, tokens, stmts))
    return tuple(result)
