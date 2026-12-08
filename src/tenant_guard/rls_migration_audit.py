# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Pure-Python PostgreSQL row-level security (RLS) migration auditor.

Scans one or more SQL migration files or directories (in lexicographic order)
using only the Python 3 standard library and checks five multi-tenant security
invariants:

* ``rls01``: application table missing ``ENABLE ROW LEVEL SECURITY`` or
  explicitly executing ``DISABLE ROW LEVEL SECURITY``.
* ``rls02``: table missing ``FORCE ROW LEVEL SECURITY`` or explicitly executing
  ``NO FORCE ROW LEVEL SECURITY`` (table owners bypass RLS otherwise).
* ``rls03``: write-capable ``CREATE POLICY`` (``FOR ALL``, ``FOR INSERT``,
  ``FOR UPDATE``, or omitted ``FOR``) missing a ``WITH CHECK (...)`` clause.
* ``rls04``: ``SECURITY DEFINER`` function or procedure missing a
  ``SET search_path`` clause.
* ``rls05``: ``CREATE``/``ALTER ROLE``/``USER`` granting ``BYPASSRLS`` or
  ``SUPERUSER``.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TextIO

ALL_RULES: tuple[str, ...] = ("rls01", "rls02", "rls03", "rls04", "rls05")

DEFAULT_IGNORE_TABLES: tuple[str, ...] = (
    "alembic_version",
    "schema_migrations",
    "flyway_schema_history",
    "spatial_ref_sys",
)

RULE_TITLES: dict[str, str] = {
    "rls01": "Enable row-level security on application tables",
    "rls02": "Force row-level security for table owners",
    "rls03": "Require WITH CHECK on write-capable RLS policies",
    "rls04": "Lock search_path on SECURITY DEFINER routines",
    "rls05": "Forbid BYPASSRLS and SUPERUSER role grants",
}

_IDENT_PART = r'(?:"(?:""|[^"])+"|[^\W\d][\w$]*)'
_QUALIFIED_IDENT = rf"(?:{_IDENT_PART}\s*\.\s*)?{_IDENT_PART}"
_IDENT_PART_RE = re.compile(_IDENT_PART)
_DOLLAR_TAG_RE = re.compile(r"\$(?:[^\W\d]\w*)?\$")

_SET_SESSION_SEARCH_PATH_RE = re.compile(
    r"^SET\s+(?:(?P<scope>LOCAL|SESSION)\s+)?search_path\s*(?:=|TO)\s*(?P<value>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_RESET_SESSION_SEARCH_PATH_RE = re.compile(
    r'^RESET\s+(?:"search_path"(?=\s|$)|(?:search_path|ALL)\b)',
    re.IGNORECASE,
)
_TX_BEGIN_RE = re.compile(
    r"^(?:BEGIN(?:\s+(?:WORK|TRANSACTION))?|START\s+TRANSACTION)\b",
    re.IGNORECASE,
)
_TX_COMMIT_RE = re.compile(
    r"^(?:COMMIT|END)(?:\s+(?:WORK|TRANSACTION))?(?:\s+AND\s+(?:NO\s+)?CHAIN)?$",
    re.IGNORECASE,
)
_TX_ROLLBACK_RE = re.compile(
    r"^(?:ROLLBACK|ABORT)(?:\s+(?:WORK|TRANSACTION))?(?:\s+AND\s+(?:NO\s+)?CHAIN)?$",
    re.IGNORECASE,
)

_CREATE_TABLE_RE = re.compile(
    rf"^CREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:(?P<temp>TEMPORARY|TEMP)\s+|UNLOGGED\s+)?"
    rf"TABLE\s+(?P<if_not_exists>IF\s+NOT\s+EXISTS\s+)?(?P<name>{_QUALIFIED_IDENT})(?=\s|\(|$)",
    re.IGNORECASE | re.DOTALL,
)
_SELECT_INTO_RE = re.compile(
    r"^SELECT\b",
    re.IGNORECASE,
)
_SELECT_INTO_AFTER_RE = re.compile(
    rf"^\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:(?P<temp>TEMPORARY|TEMP)\s+|UNLOGGED\s+)?"
    rf"(?:TABLE\s+)?(?P<name>{_QUALIFIED_IDENT})(?=\s|$)",
    re.IGNORECASE | re.DOTALL,
)
_DROP_TABLE_RE = re.compile(
    r"^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?P<rest>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_ALTER_TABLE_RE = re.compile(
    rf"^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?P<name>{_QUALIFIED_IDENT})\s+(?P<rest>.+)$",
    re.IGNORECASE | re.DOTALL,
)
_RENAME_TO_RE = re.compile(
    rf"^RENAME\s+TO\s+(?P<new_name>{_IDENT_PART})(?=\s|$)",
    re.IGNORECASE | re.DOTALL,
)
_SET_SCHEMA_RE = re.compile(
    rf"^SET\s+SCHEMA\s+(?P<new_schema>{_IDENT_PART})(?=\s|$)",
    re.IGNORECASE | re.DOTALL,
)
_RLS_ACTION_RE = re.compile(
    r"\b(?:(?P<toggle>ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY|"
    r"(?P<force>NO\s+FORCE|FORCE)\s+ROW\s+LEVEL\s+SECURITY)\b",
    re.IGNORECASE,
)

_CREATE_POLICY_RE = re.compile(
    rf"^CREATE\s+POLICY\s+(?P<policy>{_IDENT_PART})\s+ON\s+(?P<table>{_QUALIFIED_IDENT})(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_ALTER_POLICY_RE = re.compile(
    rf"^ALTER\s+POLICY\s+(?P<policy>{_IDENT_PART})\s+ON\s+(?P<table>{_QUALIFIED_IDENT})(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_DROP_POLICY_RE = re.compile(
    rf"^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?P<policy>{_IDENT_PART})\s+"
    rf"ON\s+(?P<table>{_QUALIFIED_IDENT})(?=\s|$)",
    re.IGNORECASE | re.DOTALL,
)
_POLICY_CLAUSE_SPLIT_RE = re.compile(r"\b(?:USING|WITH\s+CHECK)\b", re.IGNORECASE)
_POLICY_FOR_RE = re.compile(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", re.IGNORECASE)
_WITH_CHECK_RE = re.compile(r"\bWITH\s+CHECK\s*\(", re.IGNORECASE)

_CREATE_ROUTINE_RE = re.compile(
    rf"^CREATE\s+(?:OR\s+REPLACE\s+)?(?P<kind>FUNCTION|PROCEDURE)\s+(?P<name>{_QUALIFIED_IDENT})\s*\(",
    re.IGNORECASE | re.DOTALL,
)
_ALTER_ROUTINE_RE = re.compile(
    rf"^ALTER\s+(?P<kind>FUNCTION|PROCEDURE)\s+(?P<name>{_QUALIFIED_IDENT})\s*\(",
    re.IGNORECASE | re.DOTALL,
)
_DROP_ROUTINE_RE = re.compile(
    rf"^DROP\s+(?P<kind>FUNCTION|PROCEDURE)\s+(?:IF\s+EXISTS\s+)?(?P<name>{_QUALIFIED_IDENT})\s*\(",
    re.IGNORECASE | re.DOTALL,
)
_SECURITY_DEFINER_RE = re.compile(r"\bSECURITY\s+DEFINER\b", re.IGNORECASE)
_SECURITY_INVOKER_RE = re.compile(r"\bSECURITY\s+INVOKER\b", re.IGNORECASE)
_SET_SEARCH_PATH_RE = re.compile(
    r'\bSET\s+(?:"search_path"|search_path)\s*(?:=|TO\b|FROM\s+CURRENT\b)',
    re.IGNORECASE,
)
_RESET_SEARCH_PATH_RE = re.compile(
    r'\bRESET\s+(?:"search_path"(?=\s|$)|(?:search_path|ALL)\b)',
    re.IGNORECASE,
)

_ROLE_STMT_RE = re.compile(
    rf"^(?P<verb>CREATE|ALTER)\s+(?P<kind>ROLE|USER)\s+(?P<name>{_IDENT_PART})(?P<rest>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_ROLE_CONFIG_REST_RE = re.compile(r"^\s*(?:RENAME\b|SET\b|RESET\b|IN\s+DATABASE\b)", re.IGNORECASE)
_BYPASSRLS_RE = re.compile(r"\bBYPASSRLS\b", re.IGNORECASE)
_SUPERUSER_RE = re.compile(r"\bSUPERUSER\b", re.IGNORECASE)

DEMO_SECURE_SQL = """\
CREATE TABLE usage_records (
    id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    tokens integer NOT NULL
);

ALTER TABLE usage_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_records FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON usage_records
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

CREATE OR REPLACE FUNCTION current_tenant_id()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT NULLIF(current_setting('app.tenant_id', true), '');
$$;

CREATE ROLE app_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
"""

DEMO_VULNERABLE_SQL = """\
CREATE TABLE tenant_invoices (
    id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    amount_cents integer NOT NULL
);

CREATE POLICY invoices_policy ON tenant_invoices
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''));

CREATE OR REPLACE FUNCTION count_tenant_invoices()
RETURNS bigint
LANGUAGE sql
SECURITY DEFINER
AS $$
    SELECT count(*) FROM tenant_invoices;
$$;

CREATE ROLE reporting_worker LOGIN BYPASSRLS;
"""


@dataclass(frozen=True)
class Statement:
    """A single top-level SQL statement with comments and string bodies masked."""

    file: str
    line: int
    text: str
    string_literals: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """A single security finding emitted by the migration auditor."""

    rule_id: str
    file: str
    line: int
    target: str
    message: str


@dataclass(frozen=True)
class AuditReport:
    """Structured result of auditing one or more SQL migration sources."""

    passed: bool
    status: str
    files_scanned: int
    tables_checked: int
    finding_count: int
    rules: tuple[str, ...]
    findings: tuple[Finding, ...]
    summary: str

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "passed": self.passed,
            "files_scanned": self.files_scanned,
            "tables_checked": self.tables_checked,
            "finding_count": self.finding_count,
            "rules": list(self.rules),
            "summary": self.summary,
            "findings": [asdict(f) for f in self.findings],
        }


@dataclass
class _TableState:
    created: bool = False
    created_file: str = ""
    created_line: int = 0
    rls_enabled: bool = False
    rls_forced: bool = False
    rls_file: str = ""
    rls_line: int = 0
    disabled_at: tuple[str, int] | None = None
    no_force_at: tuple[str, int] | None = None


@dataclass
class _PolicyState:
    table_key: tuple[str, str]
    policy_name: str
    command: str
    has_with_check: bool
    file: str
    line: int


@dataclass
class _RoutineState:
    kind: str
    display_name: str
    is_security_definer: bool
    has_search_path: bool
    file: str
    line: int


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _consume_block_comment(sql: str, start: int) -> tuple[int, int]:
    """Consume a possibly nested /* ... */ block comment; return (new_index, newlines)."""
    n = len(sql)
    i = start + 2
    depth = 1
    newlines = 0
    while i < n and depth > 0:
        pair = sql[i : i + 2]
        if pair == "/*":
            depth += 1
            i += 2
        elif pair == "*/":
            depth -= 1
            i += 2
        else:
            if sql[i] == "\n":
                newlines += 1
            i += 1
    return i, newlines


def _consume_single_quoted(sql: str, quote_pos: int, escape_mode: bool) -> tuple[str, int, int]:
    """Consume a single-quoted string starting at the opening quote; return (value, new_index, newlines)."""
    n = len(sql)
    i = quote_pos + 1
    newlines = 0
    chars: list[str] = []
    while i < n:
        ch = sql[i]
        if escape_mode and ch == "\\" and i + 1 < n:
            nxt = sql[i + 1]
            if nxt == "\n":
                newlines += 1
            chars.append(nxt)
            i += 2
            continue
        if ch == "'":
            if i + 1 < n and sql[i + 1] == "'":
                chars.append("'")
                i += 2
                continue
            return "".join(chars), i + 1, newlines
        if ch == "\n":
            newlines += 1
        chars.append(ch)
        i += 1
    return "".join(chars), n, newlines


def _consume_double_quoted(sql: str, start: int) -> tuple[str, int, int]:
    """Consume a double-quoted identifier; return (verbatim_text, new_index, newlines)."""
    n = len(sql)
    i = start + 1
    newlines = 0
    while i < n:
        ch = sql[i]
        if ch == '"':
            if i + 1 < n and sql[i + 1] == '"':
                i += 2
                continue
            return sql[start : i + 1], i + 1, newlines
        if ch == "\n":
            newlines += 1
        i += 1
    return sql[start:n], n, newlines


def _consume_dollar_quoted(sql: str, start: int, tag: str) -> tuple[int, int]:
    """Consume a PostgreSQL $tag$...$tag$ literal; return (new_index, newlines)."""
    body_start = start + len(tag)
    end = sql.find(tag, body_start)
    if end == -1:
        return len(sql), sql[body_start:].count("\n")
    newlines = sql[body_start:end].count("\n")
    return end + len(tag), newlines


def _consume_quoted_or_comment(sql: str, i: int) -> tuple[str, int, int, bool, str | None] | None:
    """Match comment or quoted token at index ``i``.

    Returns ``(emitted_text, next_index, newline_count, starts_statement, string_value)`` or ``None``.
    """
    n = len(sql)
    ch = sql[i]
    two = sql[i : i + 2]

    if two == "--":
        nl = sql.find("\n", i + 2)
        return " ", n if nl == -1 else nl, 0, False, None

    if two == "/*":
        next_i, nl_count = _consume_block_comment(sql, i)
        return " " + "\n" * nl_count, next_i, nl_count, False, None

    is_escape_str = (
        ch in ("e", "E") and i + 1 < n and sql[i + 1] == "'" and (i == 0 or not _is_ident_char(sql[i - 1]))
    )
    if is_escape_str:
        str_val, next_i, nl_count = _consume_single_quoted(sql, i + 1, escape_mode=True)
        return "''" + "\n" * nl_count, next_i, nl_count, True, str_val

    if ch == "'":
        str_val, next_i, nl_count = _consume_single_quoted(sql, i, escape_mode=False)
        return "''" + "\n" * nl_count, next_i, nl_count, True, str_val

    if ch == '"':
        ident_text, next_i, nl_count = _consume_double_quoted(sql, i)
        return ident_text, next_i, nl_count, True, None

    if ch == "$" and (i == 0 or not _is_ident_char(sql[i - 1])):
        tag_match = _DOLLAR_TAG_RE.match(sql, i)
        if tag_match is not None:
            next_i, nl_count = _consume_dollar_quoted(sql, i, tag_match.group(0))
            return "$$$$" + "\n" * nl_count, next_i, nl_count, True, None

    return None


def split_sql_statements(sql: str, filename: str = "<sql>") -> list[Statement]:
    """Lex PostgreSQL SQL and split into top-level statements on semicolons.

    Strips ``--`` line comments and nested ``/* ... */`` block comments, and
    masks single-quoted strings and dollar-quoted blocks while preserving
    double-quoted identifiers and exact 1-based starting line numbers.
    """
    statements: list[Statement] = []
    buf: list[str] = []
    literals: list[str] = []
    stmt_line: int | None = None
    line = 1
    i = 0
    n = len(sql)

    def flush() -> None:
        nonlocal stmt_line
        text = "".join(buf).strip()
        if text:
            statements.append(
                Statement(
                    file=filename,
                    line=stmt_line or line,
                    text=text,
                    string_literals=tuple(literals),
                )
            )
        buf.clear()
        literals.clear()
        stmt_line = None

    while i < n:
        token = _consume_quoted_or_comment(sql, i)
        if token is not None:
            emitted, i, nl_count, starts_stmt, str_val = token
            if starts_stmt and stmt_line is None:
                stmt_line = line
            if str_val is not None:
                literals.append(str_val)
            buf.append(emitted)
            line += nl_count
            continue

        ch = sql[i]
        if ch == ";":
            flush()
        elif ch == "\n":
            buf.append("\n")
            line += 1
        else:
            if not ch.isspace() and stmt_line is None:
                stmt_line = line
            buf.append(ch)
        i += 1

    flush()
    return statements


def _normalize_ident(raw: str) -> str:
    token = raw.strip()
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return token[1:-1].replace('""', '"')
    return token.lower()


def _parse_qualified_name(raw: str, *, default_schema: str = "public") -> tuple[str, str]:
    parts = [_normalize_ident(part) for part in _IDENT_PART_RE.findall(raw)]
    if len(parts) >= 2:
        return parts[-2], parts[-1]
    return default_schema, parts[0]


def _format_table_name(key: tuple[str, str]) -> str:
    schema, table = key
    return table if schema == "public" else f"{schema}.{table}"


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, str]:
    """Return (inside_parens, remainder_after_close) starting at open_idx."""
    depth = 0
    in_double = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            if in_double and i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            in_double = not in_double
        elif not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_idx + 1 : i], text[i + 1 :]
        i += 1
    return text[open_idx + 1 :], ""


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth = 0
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            if in_double and i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            in_double = not in_double
        elif not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")" and depth > 0:
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(text[start:i].strip())
                start = i + 1
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


_TYPE_ALIASES: dict[str, str] = {
    "int": "integer",
    "int4": "integer",
    "int2": "smallint",
    "int8": "bigint",
    "bool": "boolean",
    "float4": "real",
    "float8": "double precision",
    "varchar": "character varying",
    "char": "character",
    "decimal": "numeric",
    "timestamptz": "timestamp with time zone",
    "timetz": "time with time zone",
}

_MULTIWORD_TYPE_STARTS: frozenset[str] = frozenset(
    {"double", "character", "bit", "time", "timestamp", "interval", "unsigned"}
)


def _normalize_routine_arg_types(params: str) -> tuple[str, ...]:
    """Extract canonical PostgreSQL input-argument type signature for routine identity."""
    sig: list[str] = []
    for raw_param in _split_top_level_commas(params):
        item = raw_param.strip()
        if not item:
            continue
        # Remove DEFAULT / '=' default expressions
        item = re.split(r"\bDEFAULT\b|=", item, maxsplit=1, flags=re.IGNORECASE)[0].strip()
        mode_match = re.match(r"^(INOUT|IN|OUT|VARIADIC)\s+", item, re.IGNORECASE)
        if mode_match is not None:
            mode = mode_match.group(1).upper()
            if mode == "OUT":
                continue
            item = item[mode_match.end() :].strip()
        # Strip optional parameter name before the type name
        tokens = item.split()
        if (
            len(tokens) >= 2
            and tokens[0].lower() not in _MULTIWORD_TYPE_STARTS
            and "." not in tokens[0]
            and not tokens[1].startswith("(")
        ):
            tokens = tokens[1:]
        type_str = " ".join(tokens).lower()
        # Strip type modifiers like varchar(32) or numeric(10, 2)
        type_str = re.sub(r"\([^)]*\)", "", type_str).strip()
        # Preserve array suffix []
        is_array = type_str.endswith("[]")
        base = type_str[:-2].strip() if is_array else type_str
        base = _TYPE_ALIASES.get(base, base)
        sig.append(f"{base}[]" if is_array else base)
    return tuple(sig)


def _find_select_into_target(text: str) -> tuple[bool, str] | None:
    """Locate a top-level ``INTO [TEMP|UNLOGGED] [TABLE] target`` outside parens and double quotes."""
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            _, i, _ = _consume_double_quoted(text, i)
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            if depth > 0:
                depth -= 1
            i += 1
            continue
        if (
            depth == 0
            and (i == 0 or not _is_ident_char(text[i - 1]))
            and text[i : i + 4].upper() == "INTO"
            and (i + 4 == n or not _is_ident_char(text[i + 4]))
        ):
            match = _SELECT_INTO_AFTER_RE.match(text[i + 4 :])
            if match is not None:
                return bool(match.group("temp")), match.group("name")
        i += 1
    return None


def parse_rules(raw: str) -> tuple[str, ...]:
    """Validate and normalize a comma-separated rule filter or 'all'."""
    cleaned = raw.strip().lower()
    if cleaned == "all":
        return ALL_RULES
    requested = [item.strip().lower() for item in cleaned.split(",") if item.strip()]
    if not requested:
        raise ValueError("rules must be 'all' or a comma-separated list of rule IDs (rls01..rls05)")
    unknown = sorted(set(requested) - set(ALL_RULES))
    if unknown:
        valid = ", ".join(ALL_RULES)
        raise ValueError(f"unknown rule ID(s): {', '.join(unknown)} (valid rules: {valid})")
    ordered = tuple(rule for rule in ALL_RULES if rule in requested)
    return ordered


def parse_ignore_tables(raw: str | Iterable[str]) -> frozenset[str]:
    """Normalize a comma-separated string or iterable of table names to ignore in rls01 and rls02."""
    items = raw.split(",") if isinstance(raw, str) else raw
    entries: set[str] = set()
    for item in items:
        token = item.strip()
        if not token:
            continue
        schema, table = _parse_qualified_name(token)
        if "." in token:
            entries.add(f"{schema}.{table}")
        else:
            entries.add(table)
    return frozenset(entries)


def _is_ignored_table(key: tuple[str, str], ignore_tables: frozenset[str]) -> bool:
    schema, table = key
    return table in ignore_tables or f"{schema}.{table}" in ignore_tables


def collect_sql_files(paths: Sequence[Path]) -> list[Path]:
    """Resolve file and directory paths into a deterministic lexicographically sorted list of SQL files."""
    resolved: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        if not path.exists():
            raise FileNotFoundError(f"path does not exist: {path}")
        if path.is_file():
            key = path.resolve()
            if key not in seen:
                seen.add(key)
                resolved.append(path)
        elif path.is_dir():
            children = sorted(
                (child for child in path.rglob("*.sql") if child.is_file()),
                key=lambda p: p.relative_to(path).as_posix(),
            )
            for child in children:
                key = child.resolve()
                if key not in seen:
                    seen.add(key)
                    resolved.append(child)
    return sorted(resolved, key=lambda p: p.as_posix())


class _MigrationTracker:
    """Stateful tracker across an ordered sequence of PostgreSQL migration statements."""

    def __init__(self, ignore_tables: frozenset[str]) -> None:
        self.ignore_tables = ignore_tables
        self.session_schema = "public"
        self.local_schema: str | None = None
        self.tx_saved_session_schema: str | None = None
        self.tables: dict[tuple[str, str], _TableState] = {}
        self.policies: dict[tuple[tuple[str, str], str], _PolicyState] = {}
        self.routines: dict[tuple[str, tuple[str, str], tuple[str, ...]], _RoutineState] = {}
        self.role_findings: list[Finding] = []

    @property
    def default_schema(self) -> str:
        return self.local_schema if self.local_schema is not None else self.session_schema

    def process_statement(self, stmt: Statement) -> None:
        text = stmt.text
        if self._handle_session_ddl(stmt, text):
            return
        if self._handle_table_ddl(stmt, text):
            return
        if self._handle_policy_ddl(stmt, text):
            return
        if self._handle_routine_ddl(stmt, text):
            return
        self._handle_role_ddl(stmt, text)

    def _extract_search_path_schema(self, raw_value: str, literals: tuple[str, ...]) -> str:
        if raw_value.upper() == "DEFAULT":
            return "public"
        lit_idx = 0
        for entry in _split_top_level_commas(raw_value):
            trimmed = entry.strip()
            if trimmed == "''" and lit_idx < len(literals):
                schema = literals[lit_idx].strip()
                lit_idx += 1
                if schema and schema != "$user":
                    return schema
                continue
            ident_match = _IDENT_PART_RE.search(trimmed)
            if ident_match is None:
                continue
            schema = _normalize_ident(ident_match.group(0))
            if schema != "$user":
                return schema
        return "public"

    def _handle_session_ddl(self, stmt: Statement, text: str) -> bool:
        stripped = text.strip()
        if _TX_BEGIN_RE.match(stripped) is not None:
            if self.tx_saved_session_schema is None:
                self.tx_saved_session_schema = self.session_schema
            return True
        if _TX_COMMIT_RE.match(stripped) is not None:
            self.local_schema = None
            self.tx_saved_session_schema = None
            return True
        if _TX_ROLLBACK_RE.match(stripped) is not None:
            if self.tx_saved_session_schema is not None:
                self.session_schema = self.tx_saved_session_schema
            self.local_schema = None
            self.tx_saved_session_schema = None
            return True
        if _RESET_SESSION_SEARCH_PATH_RE.match(text) is not None:
            self.session_schema = "public"
            self.local_schema = None
            return True
        set_match = _SET_SESSION_SEARCH_PATH_RE.match(text)
        if set_match is None:
            return False
        is_local = (set_match.group("scope") or "").upper() == "LOCAL"
        resolved_schema = self._extract_search_path_schema(
            set_match.group("value").strip(),
            stmt.string_literals,
        )
        if is_local:
            self.local_schema = resolved_schema
        else:
            self.session_schema = resolved_schema
            self.local_schema = None
        return True

    def _rekey_table(self, old_key: tuple[str, str], new_key: tuple[str, str]) -> None:
        if old_key not in self.tables:
            return
        self.tables[new_key] = self.tables.pop(old_key)
        for pol_key in [k for k in self.policies if k[0] == old_key]:
            pol = self.policies.pop(pol_key)
            pol.table_key = new_key
            self.policies[(new_key, pol.policy_name)] = pol

    def _record_table_creation(
        self,
        key: tuple[str, str],
        stmt: Statement,
        *,
        if_not_exists: bool,
    ) -> None:
        if if_not_exists and key in self.tables:
            existing = self.tables[key]
            if not existing.created:
                existing.created = True
                existing.created_file = stmt.file
                existing.created_line = stmt.line
            return
        self.tables[key] = _TableState(
            created=True,
            created_file=stmt.file,
            created_line=stmt.line,
        )

    def _handle_table_ddl(self, stmt: Statement, text: str) -> bool:
        create_match = _CREATE_TABLE_RE.match(text)
        if create_match is not None:
            if create_match.group("temp"):
                return True
            key = _parse_qualified_name(create_match.group("name"), default_schema=self.default_schema)
            self._record_table_creation(
                key,
                stmt,
                if_not_exists=bool(create_match.group("if_not_exists")),
            )
            return True

        if _SELECT_INTO_RE.match(text) is not None:
            into_target = _find_select_into_target(text)
            if into_target is not None:
                is_temp, raw_name = into_target
                if is_temp:
                    return True
                key = _parse_qualified_name(raw_name, default_schema=self.default_schema)
                self._record_table_creation(key, stmt, if_not_exists=False)
                return True

        drop_match = _DROP_TABLE_RE.match(text)
        if drop_match is not None:
            rest = re.sub(r"\s+(?:CASCADE|RESTRICT)\s*$", "", drop_match.group("rest"), flags=re.IGNORECASE)
            for item in _split_top_level_commas(rest):
                if not item:
                    continue
                key = _parse_qualified_name(item, default_schema=self.default_schema)
                self.tables.pop(key, None)
                for pol_key in [k for k in self.policies if k[0] == key]:
                    self.policies.pop(pol_key, None)
            return True

        alter_match = _ALTER_TABLE_RE.match(text)
        if alter_match is not None:
            self._handle_alter_table(
                _parse_qualified_name(alter_match.group("name"), default_schema=self.default_schema),
                alter_match.group("rest"),
                stmt,
            )
            return True
        return False

    def _handle_alter_table(self, key: tuple[str, str], rest: str, stmt: Statement) -> None:
        rename_match = _RENAME_TO_RE.match(rest)
        if rename_match is not None:
            self._rekey_table(key, (key[0], _normalize_ident(rename_match.group("new_name"))))
            return

        schema_match = _SET_SCHEMA_RE.match(rest)
        if schema_match is not None:
            self._rekey_table(key, (_normalize_ident(schema_match.group("new_schema")), key[1]))
            return

        actions = list(_RLS_ACTION_RE.finditer(rest))
        if not actions:
            return
        state = self.tables.setdefault(key, _TableState())
        if not state.rls_file:
            state.rls_file = stmt.file
            state.rls_line = stmt.line
        for action in actions:
            toggle = action.group("toggle")
            force = action.group("force")
            if toggle:
                if toggle.upper() == "ENABLE":
                    state.rls_enabled = True
                    state.disabled_at = None
                else:
                    state.rls_enabled = False
                    state.disabled_at = (stmt.file, stmt.line)
            elif force:
                if force.upper().startswith("NO"):
                    state.rls_forced = False
                    state.no_force_at = (stmt.file, stmt.line)
                else:
                    state.rls_forced = True
                    state.no_force_at = None

    def _handle_policy_ddl(self, stmt: Statement, text: str) -> bool:
        create_match = _CREATE_POLICY_RE.match(text)
        if create_match is not None:
            policy_name = _normalize_ident(create_match.group("policy"))
            table_key = _parse_qualified_name(create_match.group("table"), default_schema=self.default_schema)
            rest = create_match.group("rest")
            header = _POLICY_CLAUSE_SPLIT_RE.split(rest, maxsplit=1)[0]
            for_match = _POLICY_FOR_RE.search(header)
            command = for_match.group(1).upper() if for_match is not None else "ALL"
            has_with_check = _WITH_CHECK_RE.search(rest) is not None
            self.policies[(table_key, policy_name)] = _PolicyState(
                table_key=table_key,
                policy_name=policy_name,
                command=command,
                has_with_check=has_with_check,
                file=stmt.file,
                line=stmt.line,
            )
            return True

        alter_match = _ALTER_POLICY_RE.match(text)
        if alter_match is not None:
            policy_name = _normalize_ident(alter_match.group("policy"))
            table_key = _parse_qualified_name(alter_match.group("table"), default_schema=self.default_schema)
            rest = alter_match.group("rest").strip()
            existing = self.policies.get((table_key, policy_name))
            if existing is not None:
                rename_match = _RENAME_TO_RE.match(rest)
                if rename_match is not None:
                    new_name = _normalize_ident(rename_match.group("new_name"))
                    self.policies.pop((table_key, policy_name), None)
                    existing.policy_name = new_name
                    self.policies[(table_key, new_name)] = existing
                elif _WITH_CHECK_RE.search(rest) is not None:
                    existing.has_with_check = True
            return True

        drop_match = _DROP_POLICY_RE.match(text)
        if drop_match is not None:
            policy_name = _normalize_ident(drop_match.group("policy"))
            table_key = _parse_qualified_name(drop_match.group("table"), default_schema=self.default_schema)
            self.policies.pop((table_key, policy_name), None)
            return True
        return False

    def _handle_routine_ddl(self, stmt: Statement, text: str) -> bool:
        create_match = _CREATE_ROUTINE_RE.match(text)
        if create_match is not None:
            kind = create_match.group("kind").upper()
            key = _parse_qualified_name(create_match.group("name"), default_schema=self.default_schema)
            params, remainder = _extract_balanced_parens(text, create_match.end() - 1)
            arg_sig = _normalize_routine_arg_types(params)
            self.routines[(kind, key, arg_sig)] = _RoutineState(
                kind=kind,
                display_name=_format_table_name(key),
                is_security_definer=_SECURITY_DEFINER_RE.search(remainder) is not None,
                has_search_path=_SET_SEARCH_PATH_RE.search(remainder) is not None,
                file=stmt.file,
                line=stmt.line,
            )
            return True

        alter_match = _ALTER_ROUTINE_RE.match(text)
        if alter_match is not None:
            kind = alter_match.group("kind").upper()
            key = _parse_qualified_name(alter_match.group("name"), default_schema=self.default_schema)
            params, remainder = _extract_balanced_parens(text, alter_match.end() - 1)
            arg_sig = _normalize_routine_arg_types(params)
            routine = self.routines.get((kind, key, arg_sig))
            if routine is not None:
                if _SECURITY_INVOKER_RE.search(remainder) is not None:
                    routine.is_security_definer = False
                if _SECURITY_DEFINER_RE.search(remainder) is not None:
                    routine.is_security_definer = True
                if _SET_SEARCH_PATH_RE.search(remainder) is not None:
                    routine.has_search_path = True
                if _RESET_SEARCH_PATH_RE.search(remainder) is not None:
                    routine.has_search_path = False
            return True

        drop_match = _DROP_ROUTINE_RE.match(text)
        if drop_match is not None:
            kind = drop_match.group("kind").upper()
            key = _parse_qualified_name(drop_match.group("name"), default_schema=self.default_schema)
            params, _ = _extract_balanced_parens(text, drop_match.end() - 1)
            arg_sig = _normalize_routine_arg_types(params)
            self.routines.pop((kind, key, arg_sig), None)
            return True
        return False

    def _handle_role_ddl(self, stmt: Statement, text: str) -> None:
        role_match = _ROLE_STMT_RE.match(text)
        if role_match is None:
            return
        rest = role_match.group("rest")
        if _ROLE_CONFIG_REST_RE.match(rest) is not None:
            return
        grants: list[str] = []
        if _BYPASSRLS_RE.search(rest) is not None:
            grants.append("BYPASSRLS")
        if _SUPERUSER_RE.search(rest) is not None:
            grants.append("SUPERUSER")
        if grants:
            role_name = _normalize_ident(role_match.group("name"))
            verb = role_match.group("verb").upper()
            kind = role_match.group("kind").upper()
            joined = ", ".join(grants)
            self.role_findings.append(
                Finding(
                    rule_id="rls05",
                    file=stmt.file,
                    line=stmt.line,
                    target=role_name,
                    message=(
                        f"{verb} {kind} '{role_name}' grants {joined}, "
                        "which bypasses PostgreSQL row-level security."
                    ),
                )
            )

    def build_findings(self, active_rules: frozenset[str]) -> tuple[int, list[Finding]]:
        findings: list[Finding] = []
        tables_checked = 0

        for key, state in self.tables.items():
            if _is_ignored_table(key, self.ignore_tables):
                continue
            tables_checked += 1
            table_label = _format_table_name(key)

            if "rls01" in active_rules:
                if state.disabled_at is not None and not state.rls_enabled:
                    findings.append(
                        Finding(
                            rule_id="rls01",
                            file=state.disabled_at[0],
                            line=state.disabled_at[1],
                            target=table_label,
                            message=(
                                f"Table '{table_label}' runs DISABLE ROW LEVEL SECURITY "
                                "without re-enabling row-level security."
                            ),
                        )
                    )
                elif state.created and not state.rls_enabled:
                    findings.append(
                        Finding(
                            rule_id="rls01",
                            file=state.created_file,
                            line=state.created_line,
                            target=table_label,
                            message=f"Table '{table_label}' is created without ENABLE ROW LEVEL SECURITY.",
                        )
                    )

            if "rls02" in active_rules:
                if state.no_force_at is not None and not state.rls_forced:
                    findings.append(
                        Finding(
                            rule_id="rls02",
                            file=state.no_force_at[0],
                            line=state.no_force_at[1],
                            target=table_label,
                            message=(
                                f"Table '{table_label}' runs NO FORCE ROW LEVEL SECURITY, "
                                "which lets the table owner bypass RLS policies."
                            ),
                        )
                    )
                elif (state.created or state.rls_enabled) and not state.rls_forced:
                    loc_file = state.created_file if state.created else state.rls_file
                    loc_line = state.created_line if state.created else state.rls_line
                    findings.append(
                        Finding(
                            rule_id="rls02",
                            file=loc_file,
                            line=loc_line,
                            target=table_label,
                            message=(
                                f"Table '{table_label}' is missing FORCE ROW LEVEL SECURITY, "
                                "which lets the table owner bypass RLS policies."
                            ),
                        )
                    )

        if "rls03" in active_rules:
            for policy in self.policies.values():
                if policy.command in ("ALL", "INSERT", "UPDATE") and not policy.has_with_check:
                    table_label = _format_table_name(policy.table_key)
                    findings.append(
                        Finding(
                            rule_id="rls03",
                            file=policy.file,
                            line=policy.line,
                            target=f"{table_label}.{policy.policy_name}",
                            message=(
                                f"Policy '{policy.policy_name}' on table '{table_label}' covers "
                                f"FOR {policy.command} writes without a WITH CHECK clause."
                            ),
                        )
                    )

        if "rls04" in active_rules:
            for routine in self.routines.values():
                if routine.is_security_definer and not routine.has_search_path:
                    findings.append(
                        Finding(
                            rule_id="rls04",
                            file=routine.file,
                            line=routine.line,
                            target=routine.display_name,
                            message=(
                                f"SECURITY DEFINER {routine.kind} '{routine.display_name}' "
                                "is missing a SET search_path clause."
                            ),
                        )
                    )

        if "rls05" in active_rules:
            findings.extend(self.role_findings)

        findings.sort(key=lambda f: (f.file, f.line, f.rule_id, f.target))
        return tables_checked, findings


def audit_sql_sources(
    sources: Sequence[tuple[str, str]],
    *,
    rules: Iterable[str] = ALL_RULES,
    ignore_tables: Iterable[str] = DEFAULT_IGNORE_TABLES,
) -> AuditReport:
    """Audit an ordered sequence of ``(label, sql_text)`` migration sources."""
    requested_rules = set(rules)
    active_rules = tuple(rule for rule in ALL_RULES if rule in requested_rules)
    normalized_ignore = parse_ignore_tables(ignore_tables)
    tracker = _MigrationTracker(ignore_tables=normalized_ignore)
    for label, sql_text in sources:
        for stmt in split_sql_statements(sql_text, filename=label):
            tracker.process_statement(stmt)

    tables_checked, findings = tracker.build_findings(frozenset(active_rules))
    finding_count = len(findings)
    passed = finding_count == 0
    status = "pass" if passed else "fail"
    files_scanned = len(sources)
    summary = (
        f"Audited {files_scanned} SQL file(s) and {tables_checked} table(s): {finding_count} finding(s)."
    )
    return AuditReport(
        passed=passed,
        status=status,
        files_scanned=files_scanned,
        tables_checked=tables_checked,
        finding_count=finding_count,
        rules=active_rules,
        findings=tuple(findings),
        summary=summary,
    )


def audit_paths(
    paths: Sequence[Path],
    *,
    rules: Iterable[str] = ALL_RULES,
    ignore_tables: Iterable[str] = DEFAULT_IGNORE_TABLES,
) -> AuditReport:
    """Audit one or more SQL files or directories sorted lexicographically."""
    files = collect_sql_files(paths)
    if not files:
        raise FileNotFoundError("no .sql migration files found in the provided path(s)")
    sources = [(file.as_posix(), file.read_text(encoding="utf-8")) for file in files]
    return audit_sql_sources(sources, rules=rules, ignore_tables=ignore_tables)


def format_text_report(report: AuditReport, *, title: str | None = None) -> str:
    lines: list[str] = []
    if title:
        lines.append(title)
    lines.append(f"[{report.status.upper()}] {report.summary}")
    for finding in report.findings:
        lines.append(
            f"  - {finding.rule_id} {finding.file}:{finding.line} ({finding.target}): {finding.message}"
        )
    return "\n".join(lines)


def format_markdown_summary(report: AuditReport) -> str:
    lines = [
        "## Postgres RLS Migration Guard",
        "",
        f"- **Status:** `{report.status}`",
        f"- **Files scanned:** {report.files_scanned}",
        f"- **Tables checked:** {report.tables_checked}",
        f"- **Findings:** {report.finding_count}",
        f"- **Rules:** `{', '.join(report.rules)}`",
        "",
    ]
    if report.findings:
        lines += [
            "| Rule | File | Line | Target | Issue |",
            "|---|---|---|---|---|",
        ]
        for finding in report.findings:
            msg = finding.message.replace("|", "\\|")
            lines.append(
                f"| `{finding.rule_id}` | `{finding.file}` | {finding.line} | `{finding.target}` | {msg} |"
            )
    else:
        lines.append("All checked migrations satisfy the selected RLS rules.")
    lines.append("")
    return "\n".join(lines)


def write_github_output(output_path: Path, report: AuditReport) -> None:
    """Append GitHub Actions output key-value pairs to ``output_path``."""
    safe_summary = " ".join(report.summary.splitlines())
    pairs = [
        ("status", report.status),
        ("passed", "true" if report.passed else "false"),
        ("files_scanned", str(report.files_scanned)),
        ("tables_checked", str(report.tables_checked)),
        ("finding_count", str(report.finding_count)),
        ("summary", safe_summary),
    ]
    payload = "".join(f"{key}={value}\n" for key, value in pairs)
    with output_path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)


def write_github_step_summary(summary_path: Path, report: AuditReport) -> None:
    """Append a Markdown summary to ``GITHUB_STEP_SUMMARY``."""
    with summary_path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(format_markdown_summary(report))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pg-rls-audit",
        description=(
            "Audit PostgreSQL SQL migrations for missing RLS, FORCE RLS, WITH CHECK clauses, "
            "search_path locks, and BYPASSRLS or SUPERUSER roles."
        ),
    )
    parser.add_argument(
        "--path",
        action="extend",
        nargs="+",
        default=[],
        help="SQL migration file or directory to audit (may be passed multiple times).",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run built-in hardened and vulnerable migration examples.",
    )
    parser.add_argument(
        "--rules",
        default="all",
        help="Comma-separated rule subset (rls01,rls02,rls03,rls04,rls05) or 'all' (default: all).",
    )
    parser.add_argument(
        "--ignore-tables",
        default=",".join(DEFAULT_IGNORE_TABLES),
        help=(
            "Comma-separated table names excluded from rls01 and rls02 "
            f"(default: {','.join(DEFAULT_IGNORE_TABLES)})."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print structured JSON output to stdout.",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Append GitHub Actions step outputs to this file.",
    )
    parser.add_argument(
        "--github-step-summary",
        type=Path,
        default=None,
        help="Append a Markdown audit summary to this file.",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--fail-on-finding",
        action="store_true",
        help="Exit with code 1 when any finding is reported (default for --path).",
    )
    mode_group.add_argument(
        "--warn-only",
        action="store_true",
        help="Exit with code 0 even when findings are reported (default for --demo).",
    )
    return parser


def _emit_report(
    report: AuditReport,
    *,
    json_output: bool,
    github_output: Path | None,
    github_step_summary: Path | None,
    out: TextIO,
) -> None:
    if json_output:
        print(json.dumps(report.to_dict(), indent=2), file=out)
    else:
        print(format_text_report(report), file=out)
    if github_output is not None:
        write_github_output(github_output, report)
    if github_step_summary is not None:
        write_github_step_summary(github_step_summary, report)


def main(argv: Sequence[str] | None = None, *, out: TextIO | None = None, err: TextIO | None = None) -> int:
    stdout = out if out is not None else sys.stdout
    stderr = err if err is not None else sys.stderr
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.demo and args.path:
        print("error: pass either --path or --demo, not both", file=stderr)
        return 2
    if not args.demo and not args.path:
        print("error: provide --path <file-or-dir> or --demo", file=stderr)
        return 2

    try:
        rules = parse_rules(args.rules)
    except ValueError as exc:
        print(f"error: {exc}", file=stderr)
        return 2

    ignore_tables = tuple(item.strip() for item in args.ignore_tables.split(",") if item.strip())

    if args.demo:
        secure_report = audit_sql_sources(
            [("demo_hardened.sql", DEMO_SECURE_SQL)],
            rules=rules,
            ignore_tables=ignore_tables,
        )
        vulnerable_report = audit_sql_sources(
            [("demo_vulnerable.sql", DEMO_VULNERABLE_SQL)],
            rules=rules,
            ignore_tables=ignore_tables,
        )
        if args.json_output:
            payload = {
                "rule_titles": {rule: RULE_TITLES[rule] for rule in rules},
                "hardened": secure_report.to_dict(),
                "vulnerable": vulnerable_report.to_dict(),
            }
            print(json.dumps(payload, indent=2), file=stdout)
        else:
            print(format_text_report(secure_report, title="Demo 1: Hardened migration"), file=stdout)
            print("", file=stdout)
            print(format_text_report(vulnerable_report, title="Demo 2: Vulnerable migration"), file=stdout)
        if args.github_output is not None:
            write_github_output(args.github_output, vulnerable_report)
        if args.github_step_summary is not None:
            write_github_step_summary(args.github_step_summary, vulnerable_report)
        if args.fail_on_finding and not vulnerable_report.passed:
            return 1
        return 0

    try:
        report = audit_paths(
            [Path(item) for item in args.path],
            rules=rules,
            ignore_tables=ignore_tables,
        )
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=stderr)
        return 2

    _emit_report(
        report,
        json_output=args.json_output,
        github_output=args.github_output,
        github_step_summary=args.github_step_summary,
        out=stdout,
    )
    if args.warn_only:
        return 0
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
