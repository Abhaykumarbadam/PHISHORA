"""Tiny SQLite store for the scan history shown in the web application."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT    NOT NULL,
    url         TEXT    NOT NULL,
    verdict     TEXT    NOT NULL,
    score       REAL    NOT NULL,
    p_url       REAL    NOT NULL,
    p_page      REAL,
    stage2_run  INTEGER NOT NULL,
    total_ms    REAL    NOT NULL,
    result_json TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at);
"""


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    con = sqlite3.connect(str(path or DB_PATH), timeout=5.0)
    try:
        con.row_factory = sqlite3.Row
        con.executescript(SCHEMA)
        return con
    except Exception:
        con.close()
        raise


@contextmanager
def _managed_connection(path: Path | str | None = None):
    """Yield a transactional SQLite connection and always close it on exit."""
    con = connect(path)
    try:
        with con:
            yield con
    finally:
        con.close()


def save_scan(result: dict, path: Path | str | None = None) -> int:
    with _managed_connection(path) as con:
        cur = con.execute(
            "INSERT INTO scans (created_at, url, verdict, score, p_url, p_page, stage2_run, total_ms, result_json)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), result["url"], result["verdict"],
             result["score"], result["p_url"], result["p_page"], int(result["stage2_run"]),
             result["total_ms"], json.dumps(result, default=str)))
        return int(cur.lastrowid)


def recent(limit: int = 50, path: Path | str | None = None) -> list[dict]:
    with _managed_connection(path) as con:
        rows = con.execute("SELECT id, created_at, url, verdict, score, p_url, p_page, stage2_run, total_ms "
                           "FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id: int, path: Path | str | None = None) -> dict | None:
    with _managed_connection(path) as con:
        row = con.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return json.loads(row["result_json"]) if row else None


def stats(path: Path | str | None = None) -> dict:
    with _managed_connection(path) as con:
        rows = con.execute("SELECT verdict, COUNT(*) AS n FROM scans GROUP BY verdict").fetchall()
    return {r["verdict"]: r["n"] for r in rows}
