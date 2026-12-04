"""SQLite 数据库测试：保存、读取、持久化、外键、参数化 SQL、错误处理。"""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from pyast_secscan.models.database import Database, DatabaseError
from pyast_secscan.models.scanner import scan_targets


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(tmp_path / "data" / "test.db")


def test_save_and_retrieve_scan(db: Database, samples_dir: Path):
    result = scan_targets([samples_dir])
    scan_id = db.save_scan(result)

    session = db.get_scan(scan_id)
    assert session is not None
    assert session.target_path == str(samples_dir)
    assert session.scan_time == result.scan_time
    assert (session.total_files, session.parsed_files, session.failed_files, session.total_findings) == (3, 2, 1, 18)

    stored = db.get_findings(scan_id)
    assert len(stored) == 18
    assert [(f.file_path, f.line, f.rule_id) for f in stored] == [
        (f.file_path, f.line, f.rule_id) for f in result.findings
    ]
    assert stored[0].finding_id is not None


def test_save_assigns_ids_to_result(db: Database, samples_dir: Path):
    result = scan_targets([samples_dir / "vulnerable_sample.py"])
    scan_id = db.save_scan(result)
    assert result.scan_id == scan_id
    assert all(f.finding_id is not None for f in result.findings)


def test_history_persists_after_restart(tmp_path: Path, samples_dir: Path):
    path = tmp_path / "persist.db"
    Database(path).save_scan(scan_targets([samples_dir / "vulnerable_sample.py"]))

    reopened = Database(path)  # 模拟重新启动程序
    sessions = reopened.list_scans()
    assert len(sessions) == 1
    assert len(reopened.get_findings(sessions[0].scan_id)) == 18


def test_list_scans_newest_first(db: Database, samples_dir: Path):
    first = db.save_scan(scan_targets([samples_dir / "vulnerable_sample.py"]))
    second = db.save_scan(scan_targets([samples_dir / "safe_sample.py"]))
    assert [s.scan_id for s in db.list_scans()] == [second, first]


def test_safe_scan_has_no_findings(db: Database, samples_dir: Path):
    scan_id = db.save_scan(scan_targets([samples_dir / "safe_sample.py"]))
    assert db.get_findings(scan_id) == []
    assert db.get_scan(scan_id).total_findings == 0


def test_get_missing_scan_returns_none(db: Database):
    assert db.get_scan(999) is None


def test_delete_scan_cascades_to_findings(db: Database, samples_dir: Path):
    scan_id = db.save_scan(scan_targets([samples_dir / "vulnerable_sample.py"]))
    db.delete_scan(scan_id)
    assert db.get_scan(scan_id) is None
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM scan_findings").fetchone()[0] == 0


def test_foreign_key_is_enforced(db: Database):
    with pytest.raises(sqlite3.IntegrityError):
        with db.connect() as conn:
            conn.execute(
                "INSERT INTO scan_findings (scan_id, file_path, rule_id, rule_name, severity, line_number,"
                " column_number, source_snippet, description, recommendation, cwe_id)"
                " VALUES (12345, 'x.py', 'PY001', 'n', 'High', 1, 1, '', '', '', 'CWE-95')"
            )


def test_special_characters_are_stored_safely(db: Database, tmp_path: Path):
    """参数化 SQL：路径中包含单引号和 SQL 片段也能原样保存。"""
    folder = tmp_path / "it's; DROP TABLE scan_sessions; --"
    folder.mkdir()
    (folder / "a.py").write_text("eval(x)\n", encoding="utf-8")

    scan_id = db.save_scan(scan_targets([folder]))

    assert db.get_scan(scan_id).target_path == str(folder)
    assert db.get_findings(scan_id)[0].file_path == str(folder / "a.py")


def test_corrupted_database_raises_database_error(tmp_path: Path):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"this is not a sqlite database file" * 10)
    with pytest.raises(DatabaseError):
        Database(bad)
