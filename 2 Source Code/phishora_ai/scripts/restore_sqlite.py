"""Standalone SQLite restore utility for Phishora AI.

APPLICATION SHUTDOWN REQUIREMENT:
Always stop all Phishora AI Flask / Gunicorn / Waitress server processes before
restoring the SQLite database. Restoring while the application is running can
cause WAL replay corruption or lock conflicts.

This script verifies the backup header and PRAGMA integrity_check, blocks
restoration if active writers or server processes are detected, preserves any
existing target database with a timestamped pre-restore snapshot, requires
--confirm before overwriting an existing database, and replaces the target
atomically without ever modifying phishora/db.py or logging database contents.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SQLITE_HEADER = b"SQLite format 3\x00"


def resolve_default_db() -> Path:
    """Resolve the active Phishora SQLite path without altering phishora/db.py."""
    env_db = os.environ.get("PHISHORA_DB", "").strip()
    if env_db:
        return Path(env_db)
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    try:
        from phishora.config import DB_PATH

        return Path(DB_PATH)
    except Exception:
        return ROOT / "phishora_history.sqlite3"


def detect_running_app_processes() -> list[tuple[int, str]]:
    """Detect running Flask/Gunicorn/Waitress processes on Linux via /proc."""
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    me = os.getpid()
    matches: list[tuple[int, str]] = []
    markers = ("gunicorn", "waitress", "webapp/app.py", "webapp.app", "app:app")
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid in (0, me):
            continue
        try:
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        cmd = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
        lowered = cmd.lower()
        if any(m in lowered for m in markers) and "restore_sqlite.py" not in lowered:
            matches.append((pid, cmd[:120]))
    return matches


def check_no_active_writer(target: Path) -> None:
    """Abort if running Phishora server processes or active SQLite locks exist."""
    running = detect_running_app_processes()
    if running:
        pids = ", ".join(str(p) for p, _ in running)
        raise RuntimeError(
            f"Active application process(es) detected (PIDs: {pids}). "
            "Stop all Phishora server processes before restoring the database."
        )

    if not target.exists():
        return

    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(str(target), timeout=0.1)
        con.execute("BEGIN IMMEDIATE;")
        con.rollback()
    except sqlite3.OperationalError as exc:
        raise RuntimeError(
            f"Target database is actively locked or inaccessible ({exc}). "
            "Stop all writing processes before restoring."
        ) from exc
    finally:
        if con is not None:
            con.close()


def validate_backup_file(source: Path, timeout: float = 5.0) -> None:
    """Validate backup file existence, readability, SQLite header, and integrity."""
    if not source.exists():
        raise FileNotFoundError(f"Backup file does not exist: {source}")
    if not source.is_file():
        raise ValueError(f"Backup path is not a regular file: {source}")
    size = source.stat().st_size
    if size < 100:
        raise ValueError(f"Backup file is empty or truncated ({size} bytes): {source}")
    if not os.access(source, os.R_OK):
        raise PermissionError(f"Backup file is not readable: {source}")

    with open(source, "rb") as fh:
        header = fh.read(len(SQLITE_HEADER))
    if header != SQLITE_HEADER:
        raise sqlite3.DatabaseError(f"File does not have a valid SQLite header: {source}")

    uri = f"{source.resolve().as_uri()}?mode=ro"
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(uri, uri=True, timeout=timeout)
        rows = con.execute("PRAGMA integrity_check;").fetchall()
        messages = [str(r[0]) for r in rows if r]
        if messages != ["ok"]:
            raise sqlite3.DatabaseError(f"Backup failed PRAGMA integrity_check: {'; '.join(messages)}")
    finally:
        if con is not None:
            con.close()


def create_pre_restore_snapshot(target: Path, timeout: float = 5.0) -> Path:
    """Preserve the current target database cleanly before replacement."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    snapshot = target.parent / f"{target.stem}.pre_restore_{stamp}{target.suffix}"
    if snapshot.exists():
        raise FileExistsError(f"Safety snapshot path already exists: {snapshot}")

    src_con: sqlite3.Connection | None = None
    dst_con: sqlite3.Connection | None = None
    try:
        src_con = sqlite3.connect(str(target), timeout=timeout)
        dst_con = sqlite3.connect(str(snapshot), timeout=timeout)
        src_con.backup(dst_con)
        dst_con.commit()
    except Exception:
        if dst_con is not None:
            dst_con.close()
            dst_con = None
        if snapshot.exists():
            try:
                snapshot.unlink()
            except OSError:
                pass
        raise
    finally:
        if dst_con is not None:
            dst_con.close()
        if src_con is not None:
            src_con.close()
    return snapshot


def run_restore(
    source: Path,
    target: Path,
    confirm: bool = False,
    timeout: float = 5.0,
) -> tuple[Path, Path | None]:
    """Restore a verified SQLite backup cleanly onto target without silent overwrite."""
    src_path = source.expanduser().resolve()
    dst_path = target.expanduser().resolve()
    if src_path == dst_path:
        raise ValueError("Backup source and restore target must be different files.")

    # 1. Validate backup integrity before touching destination.
    validate_backup_file(src_path, timeout=timeout)

    # 2. Enforce destination safety and confirmation for destructive restore.
    target_existed = dst_path.exists()
    if target_existed:
        if not dst_path.is_file():
            raise ValueError(f"Restore target exists and is not a regular file: {dst_path}")
        if not confirm:
            raise PermissionError(
                f"Target database already exists at {dst_path}. "
                "Pass --confirm to overwrite (an automatic pre-restore snapshot will be created)."
            )

    # 3. Verify destination parent is writable and no active app/writers are using target.
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    if not os.access(dst_path.parent, os.W_OK):
        raise PermissionError(f"Destination directory is not writable: {dst_path.parent}")
    if target_existed and not os.access(dst_path, os.W_OK):
        raise PermissionError(f"Target database file is not writable: {dst_path}")

    check_no_active_writer(dst_path)

    # 4. Stage restored DB in target directory using SQLite backup API and verify it.
    staged = dst_path.parent / f".{dst_path.name}.restoring.{os.getpid()}"
    if staged.exists():
        staged.unlink()

    src_con: sqlite3.Connection | None = None
    stage_con: sqlite3.Connection | None = None
    snapshot_path: Path | None = None
    try:
        src_con = sqlite3.connect(f"{src_path.as_uri()}?mode=ro", uri=True, timeout=timeout)
        stage_con = sqlite3.connect(str(staged), timeout=timeout)
        src_con.backup(stage_con)
        stage_con.commit()
    except Exception:
        if stage_con is not None:
            stage_con.close()
            stage_con = None
        if staged.exists():
            try:
                staged.unlink()
            except OSError:
                pass
        raise
    finally:
        if stage_con is not None:
            stage_con.close()
        if src_con is not None:
            src_con.close()

    try:
        validate_backup_file(staged, timeout=timeout)
        if target_existed:
            snapshot_path = create_pre_restore_snapshot(dst_path, timeout=timeout)
        os.replace(staged, dst_path)
    except Exception:
        if staged.exists():
            try:
                staged.unlink()
            except OSError:
                pass
        raise

    # Remove stale WAL/SHM sidecars if present after stopping application and replacing DB.
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{dst_path}{suffix}")
        if sidecar.exists():
            try:
                sidecar.unlink()
            except OSError:
                pass

    return dst_path, snapshot_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Restore a verified Phishora AI SQLite backup. "
            "IMPORTANT: Stop all application processes before running restore."
        )
    )
    parser.add_argument(
        "--source",
        required=True,
        type=Path,
        help="Explicit path to the verified SQLite backup file to restore from.",
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=None,
        help="Target database path (defaults to PHISHORA_DB or phishora.config.DB_PATH).",
    )
    parser.add_argument(
        "--confirm",
        action="store_true",
        help="Explicitly confirm overwriting an existing target database.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="SQLite lock wait timeout in seconds (default: 5.0).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    target = args.target or resolve_default_db()
    try:
        restored, snapshot = run_restore(
            source=args.source,
            target=target,
            confirm=args.confirm,
            timeout=args.timeout,
        )
    except Exception as exc:
        print(f"ERROR: Restore failed: {exc}", file=sys.stderr)
        return 1

    msg = f"Restore completed successfully: {restored} ({restored.stat().st_size} bytes, integrity_check=ok)"
    if snapshot is not None:
        msg += f"; pre-restore snapshot saved at: {snapshot}"
    print(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
