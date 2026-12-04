"""SQLite 持久化：保存和查询扫描历史。

设计要点：
- 两张表：scan_sessions（一次扫描）与 scan_findings（该次扫描的检测结果），一对多；
- scan_findings.scan_id 外键引用 scan_sessions，删除扫描记录时级联删除其结果；
- 每个连接都执行 PRAGMA foreign_keys = ON（SQLite 默认不检查外键）；
- 所有 SQL 一律使用 ? 占位符传参，不拼接字符串，防止 SQL 注入；
- 每次操作新建一个连接，用完即关，可以安全地在不同线程中使用。
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional, Union

from .entities import Finding, ScanResult, ScanSession

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_sessions (
    scan_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    target_path     TEXT    NOT NULL,
    scan_time       TEXT    NOT NULL,
    total_files     INTEGER NOT NULL DEFAULT 0,
    parsed_files    INTEGER NOT NULL DEFAULT 0,
    failed_files    INTEGER NOT NULL DEFAULT 0,
    total_findings  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scan_findings (
    finding_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL REFERENCES scan_sessions(scan_id) ON DELETE CASCADE,
    file_path       TEXT    NOT NULL,
    rule_id         TEXT    NOT NULL,
    rule_name       TEXT    NOT NULL,
    severity        TEXT    NOT NULL CHECK (severity IN ('High', 'Medium', 'Low')),
    line_number     INTEGER NOT NULL,
    column_number   INTEGER NOT NULL,
    source_snippet  TEXT    NOT NULL DEFAULT '',
    description     TEXT    NOT NULL DEFAULT '',
    recommendation  TEXT    NOT NULL DEFAULT '',
    cwe_id          TEXT    NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON scan_findings(scan_id);
"""


class DatabaseError(Exception):
    """数据库操作失败。界面层捕获它并给出友好提示。"""


class Database:
    """扫描历史数据库。"""

    def __init__(self, path: Union[str, Path]) -> None:
        self.path = Path(path)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.connect() as conn:
                conn.executescript(SCHEMA)
        except (sqlite3.Error, OSError) as error:
            raise DatabaseError(f"无法打开数据库 {self.path}：{error}") from error

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """打开连接并开启外键约束；正常结束时提交，出错时回滚，最后关闭连接。"""
        conn = sqlite3.connect(self.path)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def save_scan(self, result: ScanResult) -> int:
        """保存一次扫描及其全部检测结果，返回扫描编号，并回填 result 中的编号。"""
        try:
            with self.connect() as conn:
                cursor = conn.execute(
                    "INSERT INTO scan_sessions (target_path, scan_time, total_files, parsed_files,"
                    " failed_files, total_findings) VALUES (?, ?, ?, ?, ?, ?)",
                    (result.target_path, result.scan_time, result.total_files, result.parsed_files,
                     result.failed_files, result.total_findings),
                )
                scan_id = int(cursor.lastrowid)
                for finding in result.findings:
                    cursor = conn.execute(
                        "INSERT INTO scan_findings (scan_id, file_path, rule_id, rule_name, severity,"
                        " line_number, column_number, source_snippet, description, recommendation, cwe_id)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (scan_id, finding.file_path, finding.rule_id, finding.rule_name, finding.severity,
                         finding.line, finding.column, finding.snippet, finding.description,
                         finding.recommendation, finding.cwe),
                    )
                    finding.finding_id = int(cursor.lastrowid)
        except sqlite3.Error as error:
            raise DatabaseError(f"保存扫描结果失败：{error}") from error
        result.scan_id = scan_id
        return scan_id

    def list_scans(self) -> list[ScanSession]:
        """返回全部扫描历史，最新的在前。"""
        try:
            with self.connect() as conn:
                rows = conn.execute("SELECT * FROM scan_sessions ORDER BY scan_id DESC").fetchall()
        except sqlite3.Error as error:
            raise DatabaseError(f"读取扫描历史失败：{error}") from error
        return [self._row_to_session(row) for row in rows]

    def get_scan(self, scan_id: int) -> Optional[ScanSession]:
        try:
            with self.connect() as conn:
                row = conn.execute("SELECT * FROM scan_sessions WHERE scan_id = ?", (scan_id,)).fetchone()
        except sqlite3.Error as error:
            raise DatabaseError(f"读取扫描记录失败：{error}") from error
        return self._row_to_session(row) if row else None

    def get_findings(self, scan_id: int) -> list[Finding]:
        try:
            with self.connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM scan_findings WHERE scan_id = ? ORDER BY finding_id", (scan_id,)
                ).fetchall()
        except sqlite3.Error as error:
            raise DatabaseError(f"读取检测结果失败：{error}") from error
        return [self._row_to_finding(row) for row in rows]

    def delete_scan(self, scan_id: int) -> None:
        """删除一条扫描记录；外键 ON DELETE CASCADE 会同时删除它的检测结果。"""
        try:
            with self.connect() as conn:
                conn.execute("DELETE FROM scan_sessions WHERE scan_id = ?", (scan_id,))
        except sqlite3.Error as error:
            raise DatabaseError(f"删除扫描记录失败：{error}") from error

    @staticmethod
    def _row_to_session(row: sqlite3.Row) -> ScanSession:
        return ScanSession(
            scan_id=row["scan_id"],
            target_path=row["target_path"],
            scan_time=row["scan_time"],
            total_files=row["total_files"],
            parsed_files=row["parsed_files"],
            failed_files=row["failed_files"],
            total_findings=row["total_findings"],
        )

    @staticmethod
    def _row_to_finding(row: sqlite3.Row) -> Finding:
        return Finding(
            finding_id=row["finding_id"],
            rule_id=row["rule_id"],
            rule_name=row["rule_name"],
            severity=row["severity"],
            file_path=row["file_path"],
            line=row["line_number"],
            column=row["column_number"],
            snippet=row["source_snippet"],
            description=row["description"],
            recommendation=row["recommendation"],
            cwe=row["cwe_id"],
        )
