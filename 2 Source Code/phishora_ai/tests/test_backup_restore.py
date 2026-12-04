"""Isolated tests for SQLite backup and restore utilities (tmp_path only)."""
from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import backup_sqlite  # noqa: E402
import restore_sqlite  # noqa: E402
from phishora import db  # noqa: E402


def _seed_db(path: Path, urls: list[str]) -> Path:
    for idx, url in enumerate(urls):
        db.save_scan(
            {
                "url": url,
                "verdict": "Safe" if idx % 2 == 0 else "Phishing",
                "score": 12.0 if idx % 2 == 0 else 92.5,
                "p_url": 0.12 if idx % 2 == 0 else 0.925,
                "p_page": None,
                "stage2_run": False,
                "total_ms": 15.0 + idx,
            },
            path=path,
        )
    return path


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_normal_backup_integrity_and_no_content_leak(tmp_path: Path, capsys):
    secret_url = "https://sensitive-canary-token.example/private?token=supersecretvalue123"
    src = _seed_db(tmp_path / "source.sqlite3", [secret_url, "https://www.wikipedia.org/"])
    bdir = tmp_path / "backups"

    rc = backup_sqlite.main(["--source", str(src), "--dest-dir", str(bdir)])
    out = capsys.readouterr()

    assert rc == 0
    assert "integrity_check=ok" in out.out
    assert "supersecretvalue123" not in out.out + out.err
    assert "sensitive-canary-token.example" not in out.out + out.err

    created = list(bdir.glob("source_backup_*.sqlite3"))
    assert len(created) == 1
    ok, detail = backup_sqlite.verify_sqlite_integrity(created[0])
    assert ok, detail
    rows = db.recent(limit=10, path=created[0])
    assert len(rows) == 2
    assert {r["url"] for r in rows} == {secret_url, "https://www.wikipedia.org/"}


def test_backup_refuses_silent_overwrite(tmp_path: Path, capsys):
    src = _seed_db(tmp_path / "source.sqlite3", ["https://example.org/a"])
    explicit_out = tmp_path / "fixed_backup.sqlite3"
    assert backup_sqlite.main(["--source", str(src), "--output", str(explicit_out)]) == 0
    first_hash = _sha256(explicit_out)

    _seed_db(src, ["https://example.org/b"])
    rc2 = backup_sqlite.main(["--source", str(src), "--output", str(explicit_out)])
    err2 = capsys.readouterr().err
    assert rc2 != 0
    assert "overwrite" in err2.lower()
    assert _sha256(explicit_out) == first_hash


def test_backup_during_concurrent_writes(tmp_path: Path):
    src = _seed_db(tmp_path / "concurrent.sqlite3", ["https://seed.example/"])
    bdir = tmp_path / "backups"
    stop_flag = threading.Event()
    write_errors: list[Exception] = []

    def writer_loop():
        n = 0
        while not stop_flag.is_set() and n < 25:
            try:
                _seed_db(src, [f"https://concurrent-{n}.example/check"])
                n += 1
                time.sleep(0.01)
            except Exception as exc:
                write_errors.append(exc)
                break

    t = threading.Thread(target=writer_loop, daemon=True)
    t.start()
    time.sleep(0.03)
    backup_file = backup_sqlite.run_backup(source=src, dest_dir=bdir, timeout=10.0)
    stop_flag.set()
    t.join(timeout=5.0)

    assert not write_errors
    ok, detail = backup_sqlite.verify_sqlite_integrity(backup_file)
    assert ok, detail
    rows = db.recent(limit=100, path=backup_file)
    assert len(rows) >= 1


def test_restore_into_empty_destination(tmp_path: Path):
    src = _seed_db(tmp_path / "orig.sqlite3", ["https://a.example/", "https://b.example/"])
    bak = backup_sqlite.run_backup(source=src, dest_dir=tmp_path / "backups")

    empty_target = tmp_path / "restored_dir" / "new_db.sqlite3"
    assert restore_sqlite.main(["--source", str(bak), "--target", str(empty_target)]) == 0
    rows = db.recent(limit=10, path=empty_target)
    assert len(rows) == 2


def test_restore_over_existing_requires_confirm_and_snapshots(tmp_path: Path, capsys):
    bak_src = _seed_db(tmp_path / "old.sqlite3", ["https://old-state.example/"])
    bak = backup_sqlite.run_backup(source=bak_src, dest_dir=tmp_path / "backups")

    live_db = _seed_db(tmp_path / "live.sqlite3", ["https://newer-before-restore.example/"])
    live_hash_before = _sha256(live_db)

    # Without --confirm -> rejected and original preserved identically
    rc_no = restore_sqlite.main(["--source", str(bak), "--target", str(live_db)])
    err_no = capsys.readouterr().err
    assert rc_no != 0
    assert "--confirm" in err_no
    assert _sha256(live_db) == live_hash_before

    # With --confirm -> restored and pre-restore snapshot created
    rc_yes = restore_sqlite.main(["--source", str(bak), "--target", str(live_db), "--confirm"])
    assert rc_yes == 0
    assert [r["url"] for r in db.recent(limit=10, path=live_db)] == ["https://old-state.example/"]

    snapshots = list(tmp_path.glob("live.pre_restore_*.sqlite3"))
    assert len(snapshots) == 1
    assert [r["url"] for r in db.recent(limit=10, path=snapshots[0])] == [
        "https://newer-before-restore.example/"
    ]


def test_corrupt_and_missing_backup_rejected_preserving_original(tmp_path: Path):
    live_db = _seed_db(tmp_path / "live.sqlite3", ["https://keep-me.example/"])
    live_hash = _sha256(live_db)

    # Missing backup
    assert (
        restore_sqlite.main(
            ["--source", str(tmp_path / "does_not_exist.sqlite3"), "--target", str(live_db), "--confirm"]
        )
        != 0
    )
    assert _sha256(live_db) == live_hash

    # Zero-byte backup
    empty_bak = tmp_path / "empty.sqlite3"
    empty_bak.write_bytes(b"")
    assert restore_sqlite.main(["--source", str(empty_bak), "--target", str(live_db), "--confirm"]) != 0
    assert _sha256(live_db) == live_hash

    # Non-SQLite corrupt bytes
    corrupt_bak = tmp_path / "corrupt.sqlite3"
    corrupt_bak.write_bytes(b"NOT A SQLITE DATABASE" * 20)
    assert restore_sqlite.main(["--source", str(corrupt_bak), "--target", str(live_db), "--confirm"]) != 0
    assert _sha256(live_db) == live_hash


def test_restore_rejects_active_writer_lock_and_preserves_original(tmp_path: Path):
    bak_src = _seed_db(tmp_path / "bak_src.sqlite3", ["https://backup-row.example/"])
    bak = backup_sqlite.run_backup(source=bak_src, dest_dir=tmp_path / "backups")

    live_db = _seed_db(tmp_path / "locked_live.sqlite3", ["https://active-row.example/"])
    live_hash = _sha256(live_db)

    locker = sqlite3.connect(str(live_db), timeout=5.0)
    locker.execute("BEGIN IMMEDIATE;")
    try:
        rc = restore_sqlite.main(["--source", str(bak), "--target", str(live_db), "--confirm"])
        assert rc != 0
        assert _sha256(live_db) == live_hash
    finally:
        locker.rollback()
        locker.close()


def test_permission_and_write_failures(tmp_path: Path, monkeypatch):
    # 1. Backup missing source & unwritable target
    assert backup_sqlite.main(["--source", str(tmp_path / "missing.sqlite3"), "--dest-dir", str(tmp_path)]) != 0

    src = _seed_db(tmp_path / "src.sqlite3", ["https://perm.example/"])
    target_path = tmp_path / "blocked.sqlite3"

    def fail_replace(*_args, **_kwargs):
        raise OSError("Simulated disk full / permission denied")

    monkeypatch.setattr(backup_sqlite.os, "replace", fail_replace)
    assert backup_sqlite.main(["--source", str(src), "--output", str(target_path)]) != 0
    assert not target_path.exists()

    # 2. Restore onto read-only target file -> rejected cleanly without changing contents
    monkeypatch.undo()
    bak = backup_sqlite.run_backup(source=src, dest_dir=tmp_path / "backups")
    live_db = _seed_db(tmp_path / "ro_live.sqlite3", ["https://protected.example/"])
    live_hash = _sha256(live_db)
    os.chmod(live_db, stat.S_IREAD)
    try:
        rc = restore_sqlite.main(["--source", str(bak), "--target", str(live_db), "--confirm"])
        assert rc != 0
        assert _sha256(live_db) == live_hash
    finally:
        os.chmod(live_db, stat.S_IREAD | stat.S_IWRITE)


def test_env_db_resolution_without_touching_repo_db(tmp_path: Path):
    custom_db = _seed_db(tmp_path / "env_configured.sqlite3", ["https://env-db.example/"])
    env = dict(os.environ)
    env["PHISHORA_DB"] = str(custom_db)
    env["PHISHORA_BACKUP_DIR"] = str(tmp_path / "env_backups")
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "backup_sqlite.py")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert len(list((tmp_path / "env_backups").glob("env_configured_backup_*.sqlite3"))) == 1
