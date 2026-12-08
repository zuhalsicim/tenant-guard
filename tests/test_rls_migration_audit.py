# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""Unit tests for the pure-Python PostgreSQL RLS migration auditor."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tenant_guard.rls_migration_audit import (
    ALL_RULES,
    DEMO_SECURE_SQL,
    DEMO_VULNERABLE_SQL,
    audit_paths,
    audit_sql_sources,
    main,
    parse_rules,
    split_sql_statements,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "src" / "tenant_guard" / "rls_migration_audit.py"


def test_lexer_strips_comments_and_masks_strings_and_dollar_quotes() -> None:
    sql = """\
-- leading line comment; ignored
/* outer /* nested ; comment */ still comment */
CREATE TABLE "Tenant;Orders" (
    id uuid PRIMARY KEY,
    note text DEFAULT 'hello; -- not comment /* not comment */ ''quoted''',
    escaped text DEFAULT E'line1\\'; still string \\\\ end'
);
CREATE FUNCTION helper() RETURNS text LANGUAGE plpgsql SECURITY DEFINER AS $fn$
BEGIN
    -- SET search_path = pg_catalog; inside body must not count
    PERFORM 'WITH CHECK (true)';
    RETURN 'done; still inside dollar quote';
END;
$fn$;
"""
    stmts = split_sql_statements(sql, filename="001.sql")
    assert len(stmts) == 2
    assert stmts[0].line == 3
    assert '"Tenant;Orders"' in stmts[0].text
    assert "hello" not in stmts[0].text
    assert "line1" not in stmts[0].text
    assert stmts[1].line == 8
    assert "SET search_path" not in stmts[1].text
    assert "WITH CHECK" not in stmts[1].text

    report = audit_sql_sources([("001.sql", sql)])
    rules = {f.rule_id for f in report.findings}
    assert {"rls01", "rls02", "rls04"} == rules


def test_hardened_migration_passes_all_rules() -> None:
    report = audit_sql_sources([("hardened.sql", DEMO_SECURE_SQL)])
    assert report.passed is True
    assert report.status == "pass"
    assert report.finding_count == 0
    assert report.files_scanned == 1
    assert report.tables_checked == 1
    assert report.rules == ALL_RULES


def test_vulnerable_migration_triggers_all_five_rules() -> None:
    report = audit_sql_sources([("vulnerable.sql", DEMO_VULNERABLE_SQL)])
    assert report.passed is False
    assert report.status == "fail"
    assert report.finding_count == 5
    assert [f.rule_id for f in report.findings] == ["rls01", "rls02", "rls03", "rls04", "rls05"]


def test_rls01_and_rls02_explicit_disable_and_no_force() -> None:
    sql = """\
CREATE TABLE projects (id uuid PRIMARY KEY, tenant_id text NOT NULL);
ALTER TABLE projects ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE projects DISABLE ROW LEVEL SECURITY;
ALTER TABLE projects NO FORCE ROW LEVEL SECURITY;

ALTER TABLE existing_table ENABLE ROW LEVEL SECURITY;
ALTER TABLE legacy_table DISABLE ROW LEVEL SECURITY;
ALTER TABLE owner_table NO FORCE ROW LEVEL SECURITY;
"""
    report = audit_sql_sources([("001.sql", sql)])
    found = {(f.rule_id, f.target) for f in report.findings}
    assert found == {
        ("rls01", "projects"),
        ("rls02", "projects"),
        ("rls02", "existing_table"),
        ("rls01", "legacy_table"),
        ("rls02", "owner_table"),
    }


def test_rls03_command_scopes_and_comment_bypass_guard() -> None:
    sql = """\
CREATE TABLE docs (id uuid PRIMARY KEY, tenant_id text NOT NULL);
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
ALTER TABLE docs FORCE ROW LEVEL SECURITY;

-- Safe read/delete policies (WITH CHECK is invalid for SELECT and DELETE in PostgreSQL)
CREATE POLICY p_select ON docs FOR SELECT USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY p_delete ON docs FOR DELETE USING (tenant_id = current_setting('app.tenant_id', true));

-- Safe write policies with WITH CHECK
CREATE POLICY p_insert_ok ON docs FOR INSERT WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY p_update_ok ON docs FOR UPDATE
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Vulnerable write policies: omitted FOR, FOR ALL, FOR INSERT, FOR UPDATE
CREATE POLICY p_default_bad ON docs
    USING (substring(tenant_id from 1 for 4) = 'acme') -- WITH CHECK (true)
;
CREATE POLICY p_all_bad ON docs FOR ALL USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY p_insert_bad ON docs FOR INSERT TO public;
CREATE POLICY p_update_bad ON docs FOR UPDATE USING (tenant_id = current_setting('app.tenant_id', true));
"""
    report = audit_sql_sources([("policies.sql", sql)])
    assert all(f.rule_id == "rls03" for f in report.findings)
    targets = {f.target for f in report.findings}
    assert targets == {
        "docs.p_default_bad",
        "docs.p_all_bad",
        "docs.p_insert_bad",
        "docs.p_update_bad",
    }


def test_rls04_security_definer_functions_and_procedures() -> None:
    sql = """\
CREATE FUNCTION invoker_fn() RETURNS int LANGUAGE sql AS $$ SELECT 1; $$;

CREATE FUNCTION safe_fn_eq() RETURNS int LANGUAGE sql
SECURITY DEFINER SET search_path = '' AS $$ SELECT 1; $$;

CREATE FUNCTION safe_fn_to() RETURNS int LANGUAGE sql
AS $$ SELECT 1; $$ SECURITY DEFINER SET search_path TO pg_catalog, public;

CREATE FUNCTION safe_fn_current() RETURNS int LANGUAGE sql
SECURITY DEFINER SET "search_path" FROM CURRENT AS $$ SELECT 1; $$;

CREATE OR REPLACE FUNCTION unsafe_fn(a text, b int) RETURNS int LANGUAGE plpgsql
SECURITY DEFINER AS $$
BEGIN
    -- SET search_path = pg_catalog;
    RETURN 1;
END;
$$;

CREATE PROCEDURE unsafe_proc() LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
"""
    report = audit_sql_sources([("routines.sql", sql)])
    assert [(f.rule_id, f.target) for f in report.findings] == [
        ("rls04", "unsafe_fn"),
        ("rls04", "unsafe_proc"),
    ]


def test_rls05_roles_and_users_ignore_nobypassrls_and_nosuperuser() -> None:
    sql = """\
CREATE ROLE safe_app LOGIN NOSUPERUSER NOBYPASSRLS;
ALTER ROLE safe_app WITH NOSUPERUSER NOBYPASSRLS;
CREATE USER safe_user NOSUPERUSER NOBYPASSRLS;
ALTER ROLE safe_app SET app.label = 'SUPERUSER BYPASSRLS';
ALTER ROLE safe_app RENAME TO renamed_app;

CREATE ROLE bad_bypass LOGIN BYPASSRLS;
ALTER ROLE bad_super WITH SUPERUSER;
CREATE USER bad_user_both SUPERUSER BYPASSRLS;
ALTER USER bad_user_bypass BYPASSRLS;
"""
    report = audit_sql_sources([("roles.sql", sql)])
    assert [(f.rule_id, f.target) for f in report.findings] == [
        ("rls05", "bad_bypass"),
        ("rls05", "bad_super"),
        ("rls05", "bad_user_both"),
        ("rls05", "bad_user_bypass"),
    ]
    assert "BYPASSRLS, SUPERUSER" in report.findings[2].message


def test_multi_file_migration_sequence_and_state_transitions(tmp_path: Path) -> None:
    migrations = tmp_path / "migrations"
    migrations.mkdir()

    (migrations / "001_create.sql").write_text(
        """\
CREATE TABLE public.orders (id uuid PRIMARY KEY, tenant_id text NOT NULL);
CREATE TABLE app.events (id uuid PRIMARY KEY, tenant_id text NOT NULL);
CREATE TABLE scratch_drop (id int);
CREATE TEMP TABLE temp_stage (id int);
CREATE TEMPORARY TABLE tmp_stage_two (id int);
CREATE TABLE alembic_version (version_num varchar(32) NOT NULL);
CREATE TABLE old_name (id int);
CREATE POLICY p_orders ON orders USING (tenant_id = current_setting('app.tenant_id', true));
CREATE FUNCTION fix_me() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
CREATE FUNCTION drop_me() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
""",
        encoding="utf-8",
    )

    (migrations / "002_harden.sql").write_text(
        """\
ALTER TABLE ONLY orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS app.events ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
DROP TABLE IF EXISTS scratch_drop CASCADE;
ALTER TABLE old_name RENAME TO renamed_items;
ALTER TABLE renamed_items ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER POLICY p_orders ON orders WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
ALTER FUNCTION fix_me() SET search_path = pg_catalog;
DROP FUNCTION drop_me();
""",
        encoding="utf-8",
    )

    report = audit_paths([migrations])
    assert report.passed is True
    assert report.files_scanned == 2
    assert report.tables_checked == 3
    assert report.finding_count == 0


def test_drop_policy_and_alter_routine_reset_behaviour() -> None:
    sql = """\
CREATE TABLE items (id int);
ALTER TABLE items ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY p1 ON items USING (true);
DROP POLICY IF EXISTS p1 ON items;

CREATE FUNCTION f1() RETURNS int LANGUAGE sql
SECURITY DEFINER SET search_path = pg_catalog AS $$ SELECT 1; $$;
ALTER FUNCTION f1() RESET search_path;

CREATE FUNCTION f2() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1; $$;
ALTER FUNCTION f2() SECURITY INVOKER;
"""
    report = audit_sql_sources([("seq.sql", sql)])
    assert [(f.rule_id, f.target) for f in report.findings] == [("rls04", "f1")]


def test_ignore_tables_defaults_and_custom_overrides() -> None:
    sql = """\
CREATE TABLE alembic_version (version_num text);
CREATE TABLE audit.internal_log (id int);
CREATE TABLE custom_skip (id int);
CREATE TABLE customer_data (id int);
"""
    default_report = audit_sql_sources([("m.sql", sql)])
    targets = {f.target for f in default_report.findings}
    assert "alembic_version" not in targets
    assert targets == {"audit.internal_log", "custom_skip", "customer_data"}

    custom_report = audit_sql_sources(
        [("m.sql", sql)],
        ignore_tables=("alembic_version", "audit.internal_log", "custom_skip"),
    )
    assert {f.target for f in custom_report.findings} == {"customer_data"}

    none_ignored = audit_sql_sources([("m.sql", sql)], ignore_tables=())
    assert "alembic_version" in {f.target for f in none_ignored.findings}


def test_parse_rules_validation() -> None:
    assert parse_rules("all") == ALL_RULES
    assert parse_rules("RLS05, rls01") == ("rls01", "rls05")
    with pytest.raises(ValueError, match="unknown rule ID"):
        parse_rules("rls01,rls99")
    with pytest.raises(ValueError, match="rules must be"):
        parse_rules(" , ")


def test_cli_flags_json_github_outputs_and_exit_codes(tmp_path: Path) -> None:
    vuln_file = tmp_path / "vuln.sql"
    vuln_file.write_text(DEMO_VULNERABLE_SQL, encoding="utf-8")
    gh_out = tmp_path / "gh_output.txt"
    gh_summary = tmp_path / "gh_summary.md"

    stdout = io.StringIO()
    stderr = io.StringIO()
    rc = main(
        [
            "--path",
            str(vuln_file),
            "--json",
            "--warn-only",
            "--github-output",
            str(gh_out),
            "--github-step-summary",
            str(gh_summary),
        ],
        out=stdout,
        err=stderr,
    )
    assert rc == 0
    assert stderr.getvalue() == ""
    parsed = json.loads(stdout.getvalue())
    assert parsed["status"] == "fail"
    assert parsed["passed"] is False
    assert parsed["finding_count"] == 5

    out_lines = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    assert out_lines["status"] == "fail"
    assert out_lines["passed"] == "false"
    assert out_lines["files_scanned"] == "1"
    assert out_lines["tables_checked"] == "1"
    assert out_lines["finding_count"] == "5"
    assert "5 finding(s)" in out_lines["summary"]

    summary_md = gh_summary.read_text(encoding="utf-8")
    assert "## Postgres RLS Migration Guard" in summary_md
    assert "`rls01`" in summary_md
    assert "`rls05`" in summary_md

    # Default --path fails on findings
    rc_fail = main(["--path", str(vuln_file)], out=io.StringIO(), err=io.StringIO())
    assert rc_fail == 1

    # Demo exits 0 by default and 1 with --fail-on-finding
    demo_out = io.StringIO()
    assert main(["--demo"], out=demo_out, err=io.StringIO()) == 0
    assert "Demo 1: Hardened migration" in demo_out.getvalue()
    assert "Demo 2: Vulnerable migration" in demo_out.getvalue()

    demo_json = io.StringIO()
    assert main(["--demo", "--json", "--fail-on-finding"], out=demo_json, err=io.StringIO()) == 1
    demo_payload = json.loads(demo_json.getvalue())
    assert demo_payload["hardened"]["passed"] is True
    assert demo_payload["vulnerable"]["finding_count"] == 5


def test_cli_error_paths(tmp_path: Path) -> None:
    err_missing_arg = io.StringIO()
    assert main([], out=io.StringIO(), err=err_missing_arg) == 2
    assert "provide --path" in err_missing_arg.getvalue()

    err_both = io.StringIO()
    assert main(["--demo", "--path", str(tmp_path)], out=io.StringIO(), err=err_both) == 2
    assert "not both" in err_both.getvalue()

    err_rule = io.StringIO()
    assert main(["--demo", "--rules", "rls99"], out=io.StringIO(), err=err_rule) == 2
    assert "unknown rule" in err_rule.getvalue()

    err_not_found = io.StringIO()
    assert main(["--path", str(tmp_path / "missing.sql")], out=io.StringIO(), err=err_not_found) == 2
    assert "does not exist" in err_not_found.getvalue()


def test_isolated_stdlib_only_execution(tmp_path: Path) -> None:
    """Running via `python -I -S` proves zero third-party or site-package imports at runtime."""
    clean_sql = tmp_path / "001_clean.sql"
    clean_sql.write_text(DEMO_SECURE_SQL, encoding="utf-8")

    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-I", "-S", str(SCRIPT_PATH), "--path", str(clean_sql), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True
    assert payload["finding_count"] == 0


def test_unicode_identifiers_dollar_in_ident_and_select_into() -> None:
    sql = """\
SELECT 1 AS net$usd$;
CREATE TABLE órdenes (id int);
SELECT 1 INTO TABLE daily_totals;
SELECT 1 INTO TEMP TABLE scratch_totals;
"""
    report = audit_sql_sources([("unicode.sql", sql)])
    found = {(f.rule_id, f.target) for f in report.findings}
    assert found == {
        ("rls01", "órdenes"),
        ("rls02", "órdenes"),
        ("rls01", "daily_totals"),
        ("rls02", "daily_totals"),
    }


def test_search_path_set_schema_policy_rename_and_routine_identity() -> None:
    sql = """\
SET search_path TO app, public;
CREATE TABLE app.orders (id int);
ALTER TABLE orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY p ON orders FOR UPDATE USING (true);
ALTER POLICY p ON orders RENAME TO p_current;
ALTER POLICY p_current ON app.orders WITH CHECK (true);

RESET search_path;
CREATE TABLE moved_tbl (id int);
ALTER TABLE moved_tbl SET SCHEMA app;
ALTER TABLE app.moved_tbl ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

CREATE FUNCTION calc_fee(amount integer) RETURNS integer LANGUAGE sql
SECURITY DEFINER SET search_path = pg_catalog AS $$ SELECT amount; $$;
ALTER FUNCTION calc_fee(int) RESET "search_path";

ALTER TABLE IF EXISTS fresh_tbl ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE TABLE fresh_tbl (id int);
"""
    report = audit_sql_sources([("advanced.sql", sql)])
    found = {(f.rule_id, f.target) for f in report.findings}
    assert found == {
        ("rls04", "calc_fee"),
        ("rls01", "fresh_tbl"),
        ("rls02", "fresh_tbl"),
    }


def test_multi_path_lexicographic_order_iterator_rules_empty_dir_and_quoted_ignore(tmp_path: Path) -> None:
    f1 = tmp_path / "001_create.sql"
    f2 = tmp_path / "002_harden.sql"
    f1.write_text(
        "CREATE TABLE items (id int);\nALTER TABLE items DISABLE ROW LEVEL SECURITY;\n", encoding="utf-8"
    )
    f2.write_text(
        "ALTER TABLE items ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;\n",
        encoding="utf-8",
    )

    # Pass out of order: lexicographic replay must still run 001 before 002
    report = audit_paths([f2, f1])
    assert report.passed is True

    # Iterator rules must not be exhausted during filtering
    vuln_iter = audit_sql_sources([("v.sql", DEMO_VULNERABLE_SQL)], rules=iter(("rls05",)))
    assert vuln_iter.rules == ("rls05",)
    assert [f.rule_id for f in vuln_iter.findings] == ["rls05"]

    # Empty directory fails cleanly instead of silently passing
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    err_empty = io.StringIO()
    assert main(["--path", str(empty_dir)], out=io.StringIO(), err=err_empty) == 2
    assert "no .sql migration files found" in err_empty.getvalue()

    # Quoted case-sensitive --ignore-tables preserves case on CLI and across container types
    quoted_sql = tmp_path / "quoted.sql"
    quoted_sql.write_text('CREATE TABLE "AuditLog" (id int);\n', encoding="utf-8")
    assert (
        main(
            ["--path", str(quoted_sql), "--ignore-tables", '"AuditLog"'], out=io.StringIO(), err=io.StringIO()
        )
        == 0
    )
    assert (
        audit_sql_sources(
            [("q.sql", 'CREATE TABLE "AuditLog" (id int);\n')],
            ignore_tables=frozenset({'"AuditLog"'}),
        ).passed
        is True
    )


def test_set_local_search_path_resets_on_commit_and_quoted_into_alias_ignored() -> None:
    sql = """\
CREATE TABLE public.orders (id int);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE TABLE app.orders (id int);
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

BEGIN;
SET LOCAL search_path TO app;
COMMIT;

ALTER TABLE orders DISABLE ROW LEVEL SECURITY;
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;

SELECT 1 AS "INTO phantom label";
"""
    report = audit_sql_sources([("tx.sql", sql)])
    assert [(f.rule_id, f.target) for f in report.findings] == [("rls01", "orders")]


def test_rollback_restores_session_search_path_and_quoted_search_path_values() -> None:
    sql = """\
CREATE TABLE public.orders (id int);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE TABLE app.orders (id int);
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;

BEGIN;
SET search_path TO app;
ROLLBACK;

ALTER TABLE orders DISABLE ROW LEVEL SECURITY;
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;

SET search_path = '$user', 'app';
CREATE TABLE invoices (id int);
ALTER TABLE app.invoices ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
"""
    report = audit_sql_sources([("tx_rollback.sql", sql)])
    assert [(f.rule_id, f.target) for f in report.findings] == [("rls01", "orders")]
