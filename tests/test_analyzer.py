"""End-to-end analyzer, planner, report, and CLI gate tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_pglockplan import analyze
from baysoz_pglockplan.cli import main
from baysoz_pglockplan.loader import InputError, load_catalog, load_policy
from baysoz_pglockplan.model import ActiveSession, Analysis, CatalogSnapshot, TableCatalog

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def _ids(analysis: Analysis) -> set[str]:
    return {f.rule_id for f in analysis.findings}


def _large_catalog(**kwargs: object) -> CatalogSnapshot:
    defaults: dict[str, object] = {
        "tables": {
            "public.orders": TableCatalog(
                name="public.orders",
                rows=50_000_000,
                size_bytes=20_000_000_000,
                columns={"status": "varchar(20)", "total_cents": "bigint"},
                indexes=(),
                constraints=(),
            )
        }
    }
    defaults.update(kwargs)
    return CatalogSnapshot(**defaults)  # type: ignore[arg-type]


def test_safe_example_passes_with_zero_findings() -> None:
    sql = (EXAMPLES / "002_safe.sql").read_text(encoding="utf-8")
    catalog = load_catalog(EXAMPLES / "catalog_safe.json")
    result = analyze([("002_safe.sql", sql)], catalog, project="safe")
    assert result.verdict == "PASS"
    assert result.findings == ()
    assert result.risk_score == 0
    assert [s.phase for s in result.steps] == [
        "expand",
        "expand",
        "expand",
        "backfill",
        "validate",
        "validate",
        "contract",
    ]


def test_unsafe_example_triggers_critical_rules() -> None:
    sql = (EXAMPLES / "001_unsafe.sql").read_text(encoding="utf-8")
    catalog = load_catalog(EXAMPLES / "catalog.json")
    result = analyze([("001_unsafe.sql", sql)], catalog, project="unsafe")
    assert result.verdict == "BLOCK"
    rules = _ids(result)
    assert {
        "PGP001",
        "PGP002",
        "PGP003",
        "PGP004",
        "PGP005",
        "PGP006",
        "PGP007",
        "PGP008",
        "PGP010",
        "PGP011",
        "PGP012",
        "PGP013",
        "PGP014",
        "PGP018",
    } <= rules


def test_invalid_index_masked_by_if_not_exists() -> None:
    catalog = CatalogSnapshot(
        tables={
            "public.t": TableCatalog(
                name="public.t",
                rows=5_000_000,
                indexes=({"name": "idx_t_a", "valid": False},),
            )
        }
    )
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
SET statement_timeout = '10min';
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_t_a ON public.t (a);
"""
    result = analyze([("cic.sql", sql)], catalog)
    assert "PGP003" in _ids(result)
    assert "idx_t_a" in next(f.message for f in result.findings if f.rule_id == "PGP003")
    assert "DROP INDEX CONCURRENTLY idx_t_a" in next(
        f.remediation for f in result.findings if f.rule_id == "PGP003"
    )


def test_directive_verification_clears_indisvalid_gate() -> None:
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
--+pglockplan: verify=indisvalid
CREATE INDEX CONCURRENTLY idx_a ON public.t (a);
"""
    result = analyze([("cic.sql", sql)], _large_catalog())
    assert "PGP004" not in _ids(result)


def test_not_valid_then_validate_constraint_has_zero_findings() -> None:
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
SET statement_timeout = '10min';
ALTER TABLE public.orders ADD CONSTRAINT fk_c FOREIGN KEY (c) REFERENCES p (id) NOT VALID;
ALTER TABLE public.orders VALIDATE CONSTRAINT fk_c;
SELECT conname, convalidated FROM pg_constraint WHERE NOT convalidated;
"""
    result = analyze([("fk.sql", sql)], _large_catalog())
    assert result.findings == ()
    assert result.state_summary["constraint_states"]["fk_c"] == "VALIDATED"


def test_unvalidated_constraint_reported() -> None:
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
ALTER TABLE public.orders ADD CONSTRAINT fk_c FOREIGN KEY (c) REFERENCES p (id) NOT VALID;
"""
    result = analyze([("fk.sql", sql)], _large_catalog())
    assert "PGP009" in _ids(result)


def test_valid_check_allows_not_null_without_scan_finding() -> None:
    catalog = _large_catalog()
    tbl = catalog.tables["public.orders"]
    catalog = CatalogSnapshot(
        tables={
            "public.orders": TableCatalog(
                name=tbl.name,
                rows=tbl.rows,
                constraints=(
                    {"name": "chk_status", "validated": True, "expression": "status IS NOT NULL"},
                ),
            )
        }
    )
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
SET statement_timeout = '10min';
ALTER TABLE public.orders ALTER COLUMN status SET NOT NULL;
"""
    result = analyze([("nn.sql", sql)], catalog)
    assert "PGP006" not in _ids(result)


def test_varchar_widening_from_catalog_avoids_false_rewrite_claim() -> None:
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
SET statement_timeout = '10min';
ALTER TABLE public.orders ALTER COLUMN status TYPE varchar(64);
"""
    assert "PGP007" not in _ids(analyze([("w.sql", sql)], _large_catalog()))
    catalog = CatalogSnapshot(
        tables={
            "public.orders": TableCatalog(
                "public.orders", rows=50_000_000, columns={"status": "text"}
            )
        }
    )
    assert "PGP007" in _ids(analyze([("w.sql", sql)], catalog))


def test_lock_timeout_exceeded() -> None:
    catalog = CatalogSnapshot(
        sessions=(
            ActiveSession("a", lock_mode="ACCESS EXCLUSIVE", relation="public.t", age_seconds=12),
        ),
        default_lock_timeout_ms=2000,
    )
    sql = "--+pglockplan: transaction=off\nALTER TABLE public.t ADD COLUMN x int;\n"
    result = analyze([("t.sql", sql)], catalog)
    assert "PGP015" in _ids(result)
    assert "PGP014" not in _ids(result)


def test_deadlock_cycle_detection_uses_distinct_session_ids() -> None:
    catalog = CatalogSnapshot(
        sessions=(
            ActiveSession("s1", lock_mode="ROW EXCLUSIVE", relation="public.t"),
            ActiveSession("s2", lock_mode="ROW EXCLUSIVE", relation="public.u", waiting_for="s3"),
            ActiveSession("s3", waiting_for="s2"),
        )
    )
    result = analyze([("t.sql", "SELECT 1;")], catalog)
    assert "PGP016" in _ids(result)


def test_cascading_head_of_line_blocking_detected() -> None:
    catalog = CatalogSnapshot(
        sessions=(
            ActiveSession("holder", lock_mode="ACCESS SHARE", relation="public.t", age_seconds=2),
            ActiveSession(
                "queued-ae",
                lock_mode="ACCESS SHARE",
                wait_mode="ACCESS EXCLUSIVE",
                relation="public.t",
                age_seconds=2,
            ),
        ),
        default_lock_timeout_ms=2000,
    )
    result = analyze([("t.sql", "SELECT * FROM public.t;")], catalog)
    assert "PGP014" in _ids(result)
    assert any("queued-ae" in f.message for f in result.findings if f.rule_id == "PGP014")


def test_non_transactional_ddl_violations() -> None:
    sql = """BEGIN;
CREATE INDEX CONCURRENTLY idx_a ON t (a);
REINDEX CONCURRENTLY TABLE t;
VACUUM t;
DROP INDEX CONCURRENTLY idx_a;
COMMIT;
"""
    result = analyze([("tx.sql", sql)], _large_catalog())
    assert "PGP002" in _ids(result)
    assert "PGP017" in _ids(result)
    assert sum(1 for f in result.findings if f.rule_id == "PGP017") == 3


def test_explicit_lock_mode_directive_removes_unknown_finding() -> None:
    sql = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
CREATE ACCESS METHOD am TYPE INDEX HANDLER h;
"""
    assert "PGP019" in _ids(analyze([("u.sql", sql)], _large_catalog()))
    sql2 = """--+pglockplan: transaction=off
SET lock_timeout = '2s';
SET statement_timeout = '10min';
--+pglockplan: lock_mode=SHARE UPDATE EXCLUSIVE
CREATE ACCESS METHOD am TYPE INDEX HANDLER h;
"""
    assert "PGP019" not in _ids(analyze([("u.sql", sql2)], _large_catalog()))


def test_lex_error_becomes_critical_pgp000() -> None:
    result = analyze([("broken.sql", "SELECT 'unterminated;")])
    assert "PGP000" in _ids(result)
    assert result.verdict == "BLOCK"


def test_sarif_json_and_text_reports_are_deterministic_and_attributed() -> None:
    from baysoz_pglockplan.report import ATTRIBUTION, to_json, to_sarif, to_text

    sql = (EXAMPLES / "001_unsafe.sql").read_text(encoding="utf-8")
    catalog = load_catalog(EXAMPLES / "catalog.json")
    analysis = analyze([("001_unsafe.sql", sql)], catalog, project="rep")
    sarif = json.loads(to_sarif(analysis))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["organization"] == ATTRIBUTION
    assert "baysozlabs@proton.me" in ATTRIBUTION
    assert len(sarif["runs"][0]["results"]) == len(analysis.findings)
    assert all("partialFingerprints" in r for r in sarif["runs"][0]["results"])
    doc = json.loads(to_json(analysis))
    assert doc["attribution"] == ATTRIBUTION
    assert doc["verdict"] == "BLOCK"
    assert doc["release_plan"]
    assert doc["lock_queue"]
    assert to_text(analysis) == to_text(analysis)
    assert ATTRIBUTION in to_text(analysis)


def test_loader_rejects_malformed_inputs(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"unknown_key": 1}', encoding="utf-8")
    with pytest.raises(InputError):
        load_catalog(bad)
    with pytest.raises(InputError):
        load_policy(bad)
    bad.write_text("not json", encoding="utf-8")
    with pytest.raises(InputError):
        load_catalog(bad)


def test_cli_exit_codes_and_outputs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    assert "Baysöz Labs <baysozlabs@proton.me>" in capsys.readouterr().out
    safe = str(EXAMPLES / "002_safe.sql")
    unsafe = str(EXAMPLES / "001_unsafe.sql")
    cat_safe = str(EXAMPLES / "catalog_safe.json")
    cat_unsafe = str(EXAMPLES / "catalog.json")
    assert main([safe, "--catalog", cat_safe, "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"] == "PASS"
    assert main([unsafe, "--catalog", cat_unsafe, "--format", "sarif"]) == 1
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"
    out_file = tmp_path / "report.sarif"
    assert (
        main(
            [
                unsafe,
                "--catalog",
                cat_unsafe,
                "--format",
                "sarif",
                "--output",
                str(out_file),
                "--fail-on",
                "never",
            ]
        )
        == 0
    )
    assert json.loads(out_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert main([str(tmp_path / "missing.sql")]) == 2
    capsys.readouterr()
    assert (
        main(
            [
                safe,
                "--catalog",
                cat_safe,
                "--session",
                "id=x,lock=ACCESS EXCLUSIVE,relation=public.orders,age=99,idle=true",
            ]
        )
        == 1
    )
    assert "PGP015" in capsys.readouterr().out
