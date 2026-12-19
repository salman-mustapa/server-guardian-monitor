#!/usr/bin/env python3
"""Telegram notification hook invoked by fail2ban on ban/unban events."""

from __future__ import annotations

import html
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE_DIR))
import monitor  # noqa: E402


def main() -> int:
    if len(sys.argv) < 4:
        return 1
    action = sys.argv[1].lower()  # ban | unban
    jail = sys.argv[2]
    ip = sys.argv[3]
    failures = sys.argv[4] if len(sys.argv) > 4 else "-"

    monitor.load_env_file(BASE_DIR / ".env")
    cfg = monitor.get_config()

    if action == "ban":
        title = "🚫 <b>FAIL2BAN AUTO-BAN IP</b>"
        box = [
            f"IP Diblokir: {ip}",
            f"Jail       : {jail}",
            f"Gagal      : {failures}x",
            "Status     : DIBLOKIR OTOMATIS 🛡️",
        ]
        lines = [
            title,
            f"🖥️ <code>{html.escape(cfg['hostname'])}</code> · {html.escape(monitor.now_short_str())}",
            "",
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            "⚡ <b>Buka Blokir (Jika Salah)</b>",
            f"<pre>sudo fail2ban-client set {html.escape(jail)} unbanip {html.escape(ip)}</pre>",
        ]
    else:
        title = "🔓 <b>FAIL2BAN UNBAN IP</b>"
        box = [f"IP Dibuka  : {ip}", f"Jail       : {jail}", "Status     : Masa ban selesai"]
        lines = [
            title,
            f"🖥️ <code>{html.escape(cfg['hostname'])}</code> · {html.escape(monitor.now_short_str())}",
            "",
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
        ]

    ok = monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], "\n".join(lines))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
