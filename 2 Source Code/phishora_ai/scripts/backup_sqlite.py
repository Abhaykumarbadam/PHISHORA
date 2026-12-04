"""Standalone SQLite online backup utility for Phishora AI.

Uses SQLite's supported ``Connection.backup()`` API to create consistent,
timestamped backups safely alongside concurrent writers without modifying
``phishora/db.py`` or logging any database row contents.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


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


def default_backup_dir() -> Path:
    env_dir = os.environ.get("PHISHORA_BACKUP_DIR", "").strip()
    return Path(env_dir) if env_dir else (ROOT / "backups")


def build_timestamped_filename(source_path: Path) -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    return f"{source_path.stem}_backup_{stamp}.sqlite3"


def verify_sqlite_integrity(db_path: Path, timeout: float = 5.0) -> tuple[bool, str]:
    """Run PRAGMA integrity_check on a SQLite file opened read-only."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    con: sqlite3.Connection | None = None
    try:
        con = sqlite3.connect(uri, uri=True, timeout=timeout)
        rows = con.execute("PRAGMA integrity_check;").fetchall()
        messages = [str(r[0]) for r in rows if r]
        ok = messages == ["ok"]
        return ok, "; ".join(messages) if messages else "empty integrity result"
    except sqlite3.Error as exc:
        return False, f"sqlite error during integrity check: {type(exc).__name__}"
    finally:
        if con is not None:
            con.close()


def run_backup(
    source: Path,
    dest_dir: Path | None = None,
    output: Path | None = None,
    timeout: float = 10.0,
) -> Path:
    """Perform an online SQLite backup and verify target integrity."""
    src_path = source.expanduser().resolve()
    if not src_path.exists():
        raise FileNotFoundError(f"Source database does not exist: {src_path}")
    if not src_path.is_file():
        raise ValueError(f"Source database path is not a regular file: {src_path}")
    if src_path.stat().st_size == 0:
        raise ValueError(f"Source database is empty (0 bytes): {src_path}")
    if not os.access(src_path, os.R_OK):
        raise PermissionError(f"Source database is not readable: {src_path}")

    if output is not None:
        final_dest = output.expanduser().resolve()
    else:
        target_dir = (dest_dir or default_backup_dir()).expanduser().resolve()
        final_dest = target_dir / build_timestamped_filename(src_path)

    if final_dest == src_path:
        raise ValueError("Backup destination must differ from the source database path.")
    if final_dest.exists():
        raise FileExistsError(f"Refusing to overwrite existing backup: {final_dest}")

    final_dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_dest = final_dest.parent / f".{final_dest.name}.tmp.{os.getpid()}"
    if tmp_dest.exists():
        tmp_dest.unlink()

    src_con: sqlite3.Connection | None = None
    dst_con: sqlite3.Connection | None = None
    try:
        src_con = sqlite3.connect(str(src_path), timeout=timeout)
        dst_con = sqlite3.connect(str(tmp_dest), timeout=timeout)
        src_con.backup(dst_con, pages=128, sleep=0.02)
        dst_con.commit()
    except Exception:
        if dst_con is not None:
            dst_con.close()
            dst_con = None
        if tmp_dest.exists():
            try:
                tmp_dest.unlink()
            except OSError:
                pass
        raise
    finally:
        if dst_con is not None:
            dst_con.close()
        if src_con is not None:
            src_con.close()

    ok, detail = verify_sqlite_integrity(tmp_dest, timeout=timeout)
    if not ok:
        try:
            tmp_dest.unlink()
        except OSError:
            pass
        raise sqlite3.DatabaseError(f"Backup integrity verification failed: {detail}")

    if final_dest.exists():
        try:
            tmp_dest.unlink()
        except OSError:
            pass
        raise FileExistsError(f"Refusing to overwrite existing backup: {final_dest}")

    os.replace(tmp_dest, final_dest)
    return final_dest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create a verified, timestamped online SQLite backup for Phishora AI."
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=None,
        help="Path to source SQLite database (defaults to PHISHORA_DB or phishora.config.DB_PATH).",
    )
    dest_group = parser.add_mutually_exclusive_group()
    dest_group.add_argument(
        "--dest-dir",
        type=Path,
        default=None,
        help="Directory to store timestamped backup file (defaults to PHISHORA_BACKUP_DIR or ./backups).",
    )
    dest_group.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Explicit backup file path (must not already exist).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="SQLite lock wait timeout in seconds (default: 10.0).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    source = args.source or resolve_default_db()
    try:
        backup_path = run_backup(
            source=source,
            dest_dir=args.dest_dir,
            output=args.output,
            timeout=args.timeout,
        )
    except Exception as exc:
        print(f"ERROR: Backup failed: {exc}", file=sys.stderr)
        return 1

    size_bytes = backup_path.stat().st_size
    print(f"Backup created successfully: {backup_path} ({size_bytes} bytes, integrity_check=ok)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
