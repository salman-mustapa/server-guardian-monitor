#!/usr/bin/env python3
"""
Encrypted Off-Site Backup Uploader to Telegram for mances-pc.

- Leaves ALL local backups untouched (local 7-day / 8->1 rotation stays intact).
- Takes newest local Config backup (.tar.gz, ~15 MB) and newest local DB+Redis
  snapshot folder (~118 MB).
- Encrypts both with OpenSSL AES-256-CBC + PBKDF2 (200,000 iterations, salted)
  streaming via pipes so RAM usage stays minimal on 8 GB server.
- Auto-splits any encrypted file > 45 MB into .part00, .part01, ... (under
  Telegram Bot API 50 MB limit).
- Uploads each file via curl sendDocument (streaming, low RAM) with 3x retry.
- Sends a clean mobile-friendly manifest message with SHA-256 & decrypt command.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ENV_PATH = BASE_DIR / ".env"
UPLOAD_STATE_PATH = BASE_DIR / "backup-upload-state.json"

# Reuse helper functions from monitor.py
sys.path.insert(0, str(BASE_DIR))
import monitor  # noqa: E402


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt_size(size_b: int) -> str:
    if size_b >= 1024**3:
        return f"{size_b / (1024**3):.2f} GB"
    if size_b >= 1024**2:
        return f"{size_b / (1024**2):.1f} MB"
    return f"{int(round(size_b / 1024))} KB"


def encrypt_file_aes256(src_file: Path, dest_enc: Path, passphrase: str) -> None:
    """Encrypt a single file using OpenSSL AES-256-CBC + PBKDF2 without exposing passphrase in argv."""
    env = os.environ.copy()
    env["BACKUP_ENC_PASS"] = passphrase
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "200000",
            "-salt",
            "-in",
            str(src_file),
            "-out",
            str(dest_enc),
            "-pass",
            "env:BACKUP_ENC_PASS",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"openssl encrypt failed: {proc.stderr.strip()[:200]}")


def archive_and_encrypt_dir_aes256(src_dir: Path, dest_enc: Path, passphrase: str) -> None:
    """Tar a directory (uncompressed since DB dumps are already .gz) and stream-encrypt with AES-256."""
    env = os.environ.copy()
    env["BACKUP_ENC_PASS"] = passphrase
    tar_proc = subprocess.Popen(
        ["tar", "-C", str(src_dir.parent), "-cf", "-", src_dir.name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    enc_proc = subprocess.Popen(
        [
            "openssl",
            "enc",
            "-aes-256-cbc",
            "-pbkdf2",
            "-iter",
            "200000",
            "-salt",
            "-out",
            str(dest_enc),
            "-pass",
            "env:BACKUP_ENC_PASS",
        ],
        stdin=tar_proc.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert tar_proc.stdout is not None
    tar_proc.stdout.close()
    _, enc_err = enc_proc.communicate(timeout=600)
    _, tar_err = tar_proc.communicate(timeout=60)
    if tar_proc.returncode != 0:
        raise RuntimeError(f"tar failed: {tar_err.decode(errors='replace').strip()[:200]}")
    if enc_proc.returncode != 0:
        raise RuntimeError(f"openssl encrypt failed: {enc_err.decode(errors='replace').strip()[:200]}")


def split_file_if_needed(enc_file: Path, max_chunk_mb: int = 45) -> list[Path]:
    """Split file into .part00, .part01, ... if size exceeds max_chunk_mb; otherwise return [enc_file]."""
    max_bytes = max_chunk_mb * 1024 * 1024
    if enc_file.stat().st_size <= max_bytes:
        return [enc_file]

    prefix = str(enc_file) + ".part"
    proc = subprocess.run(
        ["split", "-b", f"{max_chunk_mb}m", "-d", "-a", "2", str(enc_file), prefix],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"split failed: {proc.stderr.strip()[:200]}")

    parts = sorted(enc_file.parent.glob(enc_file.name + ".part*"))
    if not parts:
        raise RuntimeError("split produced no part files")
    return parts


def send_telegram_document(
    bot_token: str,
    chat_id: str,
    file_path: Path,
    caption: str,
    dry_run: bool = False,
    retries: int = 3,
) -> bool:
    """Upload a document to Telegram Bot API via streaming curl (low RAM, never leaks token)."""
    if dry_run:
        print(f"[DRY-RUN UPLOAD] {file_path.name} ({fmt_size(file_path.stat().st_size)}) | {caption}")
        return True

    if not bot_token or not chat_id:
        print("ERROR: TELEGRAM_BOT_TOKEN atau chat_id kosong", file=sys.stderr)
        return False

    # Pass URL via curl config on stdin so bot token NEVER appears in `ps` process list!
    url = f"https://api.telegram.org/bot{bot_token}/sendDocument"
    curl_cfg = f'url = "{url}"\n'

    for attempt in range(1, retries + 1):
        proc = subprocess.run(
            [
                "curl",
                "-sS",
                "--fail-with-body",
                "--max-time",
                "180",
                "-K",
                "-",
                "-F",
                f"chat_id={chat_id}",
                "-F",
                "parse_mode=HTML",
                "-F",
                f"caption={caption}",
                "-F",
                f"document=@{file_path}",
            ],
            input=curl_cfg,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            try:
                data = json.loads(proc.stdout)
                if data.get("ok"):
                    return True
            except json.JSONDecodeError:
                pass
        if attempt < retries:
            time.sleep(10 * attempt)

    print(
        f"[{monitor.now_short_str()}] ERROR: Gagal upload {file_path.name} ke Telegram setelah {retries}x coba.",
        file=sys.stderr,
    )
    return False


def find_latest_backups(cfg: dict[str, Any]) -> tuple[Path | None, Path | None, int, int]:
    """Return (latest_cfg_archive, latest_db_snapshot_dir, cfg_count, db_count)."""
    cfg_daily = cfg["cfg_backup_dir"] / "daily"
    cfg_archives = sorted(cfg_daily.glob("*.tar.gz")) if cfg_daily.is_dir() else []
    latest_cfg = cfg_archives[-1] if cfg_archives else None

    db_snaps_dir = cfg["db_backup_dir"] / "snapshots"
    db_snaps = sorted([p for p in db_snaps_dir.iterdir() if p.is_dir()]) if db_snaps_dir.is_dir() else []
    latest_db = db_snaps[-1] if db_snaps else None

    return latest_cfg, latest_db, len(cfg_archives), len(db_snaps)


def format_upload_summary(
    hostname: str,
    date_tag: str,
    cfg_info: dict[str, Any] | None,
    db_info: dict[str, Any] | None,
    cfg_local_count: int,
    db_local_count: int,
    errors: list[str],
) -> str:
    ok = len(errors) == 0
    icon = "✅" if ok else "🚨"
    title = "BACKUP OFFSITE TELEGRAM SELESAI" if ok else "ALERT UPLOAD BACKUP TELEGRAM GAGAL!"

    rows = [f"Tanggal   : {date_tag}", "Enkripsi  : AES-256-CBC (PBKDF2)"]
    if cfg_info:
        rows.append(
            f"Config    : {fmt_size(cfg_info['size_b'])} ({cfg_info['parts']} file) {'🟢' if cfg_info['ok'] else '🔴'}"
        )
    else:
        rows.append("Config    : tidak ditemukan 🔴")

    if db_info:
        rows.append(
            f"Database  : {fmt_size(db_info['size_b'])} ({db_info['parts']} part) {'🟢' if db_info['ok'] else '🔴'}"
        )
    else:
        rows.append("Database  : tidak ditemukan 🔴")

    rows.append(f"Lokal     : {db_local_count} DB snap | {cfg_local_count} cfg (aman)")

    lines = [
        f"{icon} <b>{title}</b>",
        f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(monitor.now_short_str())}",
        "",
        "<pre>" + html.escape("\n".join(rows)) + "</pre>",
    ]

    if cfg_info and db_info and ok:
        lines.extend(
            [
                "",
                "🔐 <b>SHA-256 (Arsip Terenkripsi)</b>",
                f"• Config: <code>{cfg_info['sha256'][:16]}…</code>",
                f"• DB    : <code>{db_info['sha256'][:16]}…</code>",
                "",
                "ℹ️ Backup lokal tetap dipertahankan (rotasi 7 hari / 8→1). "
                "Panduan dekripsi: <code>/DATA/AppData/_backups/RESTORE-TELEGRAM.md</code>",
            ]
        )

    if errors:
        lines.append("")
        lines.append("🔍 <b>Kendala</b>")
        for err in errors:
            lines.append(f"• {html.escape(err)}")
        lines.append("")
        lines.append("ℹ️ Backup lokal di server <b>TIDAK dihapus</b> dan tetap aman.")

    return "\n".join(lines)


def save_upload_state(ok: bool, date_tag: str, errors: list[str]) -> None:
    payload = {
        "last_run_ts": time.time(),
        "last_run_str": monitor.now_short_str(),
        "date_tag": date_tag,
        "ok": ok,
        "errors": errors,
    }
    tmp = UPLOAD_STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(UPLOAD_STATE_PATH)


def run_backup_upload(cfg: dict[str, Any], dry_run: bool = False) -> int:
    bot_token = cfg["bot_token"]
    chat_id = os.environ.get("TELEGRAM_BACKUP_CHAT_ID", "").strip() or cfg["chat_id"]
    passphrase = os.environ.get("BACKUP_ENCRYPTION_KEY", "").strip()
    max_chunk_mb = int(os.environ.get("TELEGRAM_SPLIT_MB", "45"))
    date_tag = datetime.now().astimezone().strftime("%Y-%m-%d")

    if not passphrase:
        print("ERROR: BACKUP_ENCRYPTION_KEY belum diisi di .env!", file=sys.stderr)
        return 1

    latest_cfg, latest_db, cfg_count, db_count = find_latest_backups(cfg)
    errors: list[str] = []
    cfg_info: dict[str, Any] | None = None
    db_info: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="mances-tg-backup-") as tmpdir:
        tmp = Path(tmpdir)
        os.chmod(tmp, 0o700)

        # 1. Encrypt & upload Config backup (~15 MB)
        if not latest_cfg:
            errors.append("File backup config terbaru tidak ditemukan")
        else:
            try:
                cfg_enc = tmp / f"{cfg['hostname']}-config-{date_tag}.tar.gz.enc"
                encrypt_file_aes256(latest_cfg, cfg_enc, passphrase)
                cfg_sha = sha256_file(cfg_enc)
                cfg_size = cfg_enc.stat().st_size
                cfg_parts = split_file_if_needed(cfg_enc, max_chunk_mb=max_chunk_mb)
                all_cfg_ok = True
                for idx, part in enumerate(cfg_parts, start=1):
                    part_label = f"Part {idx}/{len(cfg_parts)}" if len(cfg_parts) > 1 else "1/1"
                    caption = (
                        f"📦 <b>Backup Config</b> · <code>{date_tag}</code>\n"
                        f"Part {part_label} · {fmt_size(part.stat().st_size)} · AES-256"
                    )
                    if not send_telegram_document(bot_token, chat_id, part, caption, dry_run=dry_run):
                        all_cfg_ok = False
                        errors.append(f"Gagal upload config {part.name}")
                    elif not dry_run and idx < len(cfg_parts):
                        time.sleep(2)
                cfg_info = {
                    "ok": all_cfg_ok,
                    "size_b": cfg_size,
                    "parts": len(cfg_parts),
                    "sha256": cfg_sha,
                }
            except Exception as exc:
                errors.append(f"Enkripsi config gagal: {exc}")

        # 2. Archive, encrypt, split (45 MB), and upload Full DB + Redis snapshot (~118 MB)
        if not latest_db:
            errors.append("Folder snapshot backup database terbaru tidak ditemukan")
        else:
            try:
                db_enc = tmp / f"{cfg['hostname']}-db-{date_tag}.tar.enc"
                archive_and_encrypt_dir_aes256(latest_db, db_enc, passphrase)
                db_sha = sha256_file(db_enc)
                db_size = db_enc.stat().st_size
                db_parts = split_file_if_needed(db_enc, max_chunk_mb=max_chunk_mb)
                # Remove unsplit file early to save /tmp space once parts are created
                if len(db_parts) > 1 and db_enc.exists():
                    db_enc.unlink()
                all_db_ok = True
                for idx, part in enumerate(db_parts, start=1):
                    caption = (
                        f"🗄️ <b>Backup DB+Redis</b> · <code>{date_tag}</code>\n"
                        f"Part {idx}/{len(db_parts)} · {fmt_size(part.stat().st_size)} · AES-256\n"
                        f"Snapshot: <code>{html.escape(latest_db.name)}</code>"
                    )
                    if not send_telegram_document(bot_token, chat_id, part, caption, dry_run=dry_run):
                        all_db_ok = False
                        errors.append(f"Gagal upload DB {part.name}")
                    elif not dry_run and idx < len(db_parts):
                        time.sleep(2)
                db_info = {
                    "ok": all_db_ok,
                    "size_b": db_size,
                    "parts": len(db_parts),
                    "sha256": db_sha,
                }
            except Exception as exc:
                errors.append(f"Enkripsi DB gagal: {exc}")

    # 3. Send clean summary message to Telegram
    summary_msg = format_upload_summary(
        hostname=cfg["hostname"],
        date_tag=date_tag,
        cfg_info=cfg_info,
        db_info=db_info,
        cfg_local_count=cfg_count,
        db_local_count=db_count,
        errors=errors,
    )
    monitor.send_telegram(bot_token, chat_id, summary_msg, dry_run=dry_run)

    if not dry_run:
        save_upload_state(ok=(len(errors) == 0), date_tag=date_tag, errors=errors)

    return 0 if len(errors) == 0 else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload encrypted daily backups to Telegram")
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV_PATH, help="Path to .env file")
    parser.add_argument("--dry-run", action="store_true", help="Encrypt/split locally without uploading")
    args = parser.parse_args()

    monitor.load_env_file(args.env)
    cfg = monitor.get_config()
    return run_backup_upload(cfg, dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
