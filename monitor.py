#!/usr/bin/env python3
"""
Server Guardian Monitor for mances-pc.

Monitors independently (OR logic — any single metric >= threshold alerts immediately):
1. CPU >= 90%      -> Top 5 OS CPU processes + Top 5 Docker CPU containers + diagnosis
2. RAM >= 90%      -> Top 5 OS RAM processes + Top 5 Docker RAM containers + diagnosis
3. Swap >= 90%     -> Top 5 OS RAM processes + Top 5 Docker RAM containers + OOM/swap diagnosis
4. Disk >= 90%     -> Top 5 largest folders on that mount + Docker disk summary + diagnosis
5. Docker health   -> Any container in unhealthy / restarting state
6. SSH security    -> Brute-force (> 5 fails / 60s, single or multi-IP) &
                      CRITICAL alert if a successful login follows failed attempts/brute-force.

Sends clean, mobile-friendly HTML alerts via Telegram Bot API (stdlib only).
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ENV_PATH = BASE_DIR / ".env"
DEFAULT_STATE_PATH = BASE_DIR / "state.json"

# --- SSH log parsing patterns (Ubuntu 24.04 ISO-8601 + classic syslog fallback) ---
ISO_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+\S+\s+sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)
SYSLOG_TS_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)

FAILED_AUTH_RE = re.compile(
    r"^Failed\s+(?P<method>\S+)\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)
INVALID_USER_RE = re.compile(
    r"^Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)
MAX_AUTH_RE = re.compile(
    r"^error:\s+maximum authentication attempts exceeded for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)
ACCEPTED_RE = re.compile(
    r"^Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F:.]+)\s+port\s+(?P<port>\d+)"
)


def load_env_file(env_path: Path) -> dict[str, str]:
    """Load simple KEY=VALUE pairs from .env without overriding explicit env vars."""
    values: dict[str, str] = {}
    if env_path.is_file():
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip().strip('"').strip("'")
            values[key] = val
    for k, v in values.items():
        os.environ.setdefault(k, v)
    return values


def get_config() -> dict[str, Any]:
    return {
        "bot_token": os.environ.get("TELEGRAM_BOT_TOKEN", "").strip(),
        "chat_id": os.environ.get("TELEGRAM_CHAT_ID", "").strip(),
        "hostname": os.environ.get("SERVER_NAME", socket.gethostname()),
        "cpu_threshold": float(os.environ.get("CPU_THRESHOLD", "90")),
        "ram_threshold": float(os.environ.get("RAM_THRESHOLD", "90")),
        "swap_threshold": float(os.environ.get("SWAP_THRESHOLD", "90")),
        "disk_threshold": float(os.environ.get("DISK_THRESHOLD", "90")),
        "recovery_threshold": float(os.environ.get("RECOVERY_THRESHOLD", "80")),
        "resource_cooldown_sec": int(os.environ.get("RESOURCE_COOLDOWN_MINUTES", "15")) * 60,
        "bruteforce_max_fails": int(os.environ.get("BRUTEFORCE_MAX_FAILS", "5")),
        "bruteforce_window_sec": int(os.environ.get("BRUTEFORCE_WINDOW_SECONDS", "60")),
        "bruteforce_cooldown_sec": int(os.environ.get("BRUTEFORCE_COOLDOWN_MINUTES", "10")) * 60,
        "success_after_fail_window_sec": int(
            os.environ.get("SUCCESS_AFTER_FAIL_WINDOW_SECONDS", "900")
        ),
        "auth_log_path": Path(os.environ.get("AUTH_LOG_PATH", "/var/log/auth.log")),
        "state_path": Path(os.environ.get("STATE_FILE", str(DEFAULT_STATE_PATH))),
        "cpu_sample_sec": float(os.environ.get("CPU_SAMPLE_SECONDS", "2.0")),
        "healthchecks_url": os.environ.get("HEALTHCHECKS_PING_URL", "").strip(),
        "trusted_ssh_cidrs": [
            c.strip()
            for c in os.environ.get("TRUSTED_SSH_CIDRS", "100.64.0.0/10,127.0.0.0/8,::1/128").split(",")
            if c.strip()
        ],
        "alert_foreign_ssh": os.environ.get("ALERT_FOREIGN_SSH_LOGIN", "true").strip().lower()
        in ("1", "true", "yes", "on"),
        "backup_max_age_hours": float(os.environ.get("BACKUP_MAX_AGE_HOURS", "26")),
        "db_backup_dir": Path(
            os.environ.get(
                "DB_BACKUP_DIR",
                "/DATA/AppData/_backups/databases"
                if Path("/DATA/AppData/_backups/databases").is_dir()
                else str(Path.home() / "server-backups" / "databases"),
            )
        ),
        "cfg_backup_dir": Path(
            os.environ.get(
                "CFG_BACKUP_DIR",
                "/DATA/AppData/_backups"
                if Path("/DATA/AppData/_backups").is_dir()
                else str(Path.home() / "server-backups"),
            )
        ),
    }


def now_short_str() -> str:
    return datetime.now().astimezone().strftime("%d %b %H:%M:%S %Z")


def status_dot(pct: float, warn: float = 75.0, crit: float = 90.0) -> str:
    if pct >= crit:
        return "🔴"
    if pct >= warn:
        return "🟡"
    return "🟢"


def trunc(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    return text[: max(1, width - 1)] + "…"


def compact_mem_mib(mib: float) -> str:
    if mib >= 1024:
        return f"{mib / 1024:.1f}G"
    return f"{int(round(mib))}M"


def compact_docker_mem(mem_usage: str) -> str:
    """Turn '746.3MiB / 7.671GiB' into '746M' or '1.2G'."""
    used = mem_usage.split("/", 1)[0].strip()
    m = re.match(r"^([0-9.]+)\s*([KMGTP]i?B|B)$", used, re.IGNORECASE)
    if not m:
        return trunc(used, 6)
    val = float(m.group(1))
    unit = m.group(2).upper()
    if unit.startswith("G"):
        return f"{val:.1f}G"
    if unit.startswith("M"):
        return f"{int(round(val))}M"
    if unit.startswith("K"):
        return f"{int(round(val))}K"
    return f"{int(round(val))}B"


def load_state(state_path: Path) -> dict[str, Any]:
    default_state: dict[str, Any] = {
        "resource": {
            "cpu_alert_active": False,
            "ram_alert_active": False,
            "swap_alert_active": False,
            "disk_alert_active": False,
            "docker_alert_active": False,
            "last_cpu_alert_ts": 0.0,
            "last_ram_alert_ts": 0.0,
            "last_swap_alert_ts": 0.0,
            "last_disk_alert_ts": 0.0,
            "last_docker_alert_ts": 0.0,
            "last_unhealthy_containers": [],
        },
        "auth": {
            "inode": None,
            "offset": 0,
            "recent_fails": [],
            "last_bruteforce_ts": 0.0,
            "ip_cooldowns": {},
            "global_bruteforce_cooldown_ts": 0.0,
        },
    }
    if not state_path.is_file():
        return default_state
    try:
        loaded = json.loads(state_path.read_text(encoding="utf-8"))
        for section, defaults in default_state.items():
            if section not in loaded or not isinstance(loaded[section], dict):
                loaded[section] = defaults
            else:
                for k, v in defaults.items():
                    loaded[section].setdefault(k, v)
        return loaded
    except Exception:
        return default_state


def save_state(state_path: Path, state: dict[str, Any]) -> None:
    tmp_path = state_path.with_suffix(".tmp")
    tmp_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.chmod(tmp_path, 0o600)
    tmp_path.replace(state_path)


# ==============================================================================
# Telegram Notification Sender
# ==============================================================================


def _strip_html_tags(text: str) -> str:
    """Fallback plain-text sanitizer when Telegram rejects HTML entities."""
    plain = re.sub(r"<[^>]+>", "", text)
    return html.unescape(plain)


def send_telegram(bot_token: str, chat_id: str, html_message: str, dry_run: bool = False) -> bool:
    """Send an HTML-formatted message to Telegram with retries & plain-text fallback (never logs token)."""
    trimmed = html_message[:3950]
    if len(html_message) > 3950:
        # Avoid broken unclosed <pre> or <code> tags on truncation
        if trimmed.count("<pre>") > trimmed.count("</pre>"):
            trimmed += "</pre>"
        if trimmed.count("<code>") > trimmed.count("</code>"):
            trimmed += "</code>"
        trimmed = trimmed + "\n<i>...(terpotong batas Telegram)</i>"

    if dry_run:
        print("=== [DRY-RUN TELEGRAM MESSAGE] ===")
        print(trimmed)
        print("==================================")
        return True

    if not bot_token or not chat_id:
        print(
            f"[{now_short_str()}] WARN: TELEGRAM_BOT_TOKEN atau TELEGRAM_CHAT_ID belum diisi. "
            "Alert dicatat ke log lokal saja.",
            file=sys.stderr,
        )
        return False

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    ctx = ssl.create_default_context()
    use_html = True

    for attempt in range(1, 4):
        params: dict[str, str] = {
            "chat_id": chat_id,
            "text": trimmed if use_html else _strip_html_tags(trimmed)[:4000],
            "disable_web_page_preview": "true",
        }
        if use_html:
            params["parse_mode"] = "HTML"
        payload = urllib.parse.urlencode(params).encode("utf-8")
        req = urllib.request.Request(url, data=payload, method="POST")

        try:
            with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                data = json.loads(body)
                if data.get("ok"):
                    return True
                print(
                    f"[{now_short_str()}] ERROR: Telegram API returned not-ok: {data.get('description')}",
                    file=sys.stderr,
                )
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")[:300]
            print(
                f"[{now_short_str()}] ERROR: Telegram HTTP {exc.code} (attempt {attempt}/3): {err_body}",
                file=sys.stderr,
            )
            if exc.code == 400 and use_html and "parse entities" in err_body.lower():
                use_html = False
                continue
            if exc.code == 429:
                wait_s = 2 * attempt
                try:
                    j = json.loads(err_body)
                    wait_s = min(int(j.get("parameters", {}).get("retry_after", wait_s)), 8)
                except Exception:
                    pass
                time.sleep(wait_s)
                continue
            if exc.code >= 500 and attempt < 3:
                time.sleep(1.5 * attempt)
                continue
            return False
        except Exception as exc:
            print(
                f"[{now_short_str()}] ERROR: Gagal kirim Telegram ({type(exc).__name__}, attempt {attempt}/3)",
                file=sys.stderr,
            )
            if attempt < 3:
                time.sleep(1.5 * attempt)
                continue
            return False
    return False


def ping_healthchecks(ping_url: str, dry_run: bool = False) -> bool:
    """Send lightweight heartbeat ping to Healthchecks.io without logging the URL/UUID."""
    if not ping_url:
        return False
    if dry_run:
        print("[DRY-RUN] Healthchecks.io ping skipped (URL configured).")
        return True
    req = urllib.request.Request(
        ping_url,
        headers={"User-Agent": "mances-pc-server-guardian/1.0"},
        method="GET",
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        print(
            f"[{now_short_str()}] WARN: Healthchecks ping gagal ({type(exc).__name__})",
            file=sys.stderr,
        )
        return False


# ==============================================================================
# Resource Monitoring & Root Cause Diagnosis
# ==============================================================================


def _read_proc_stat() -> tuple[int, int]:
    """Return (idle_ticks, total_ticks) from /proc/stat aggregate cpu line."""
    with open("/proc/stat", "r", encoding="utf-8") as fh:
        first_line = fh.readline()
    parts = first_line.split()
    values = [int(x) for x in parts[1:]]
    idle = values[3] + (values[4] if len(values) > 4 else 0)  # idle + iowait
    total = sum(values)
    return idle, total


def measure_cpu_percent(sample_seconds: float = 2.0) -> float:
    idle1, total1 = _read_proc_stat()
    time.sleep(max(0.2, sample_seconds))
    idle2, total2 = _read_proc_stat()
    total_delta = total2 - total1
    idle_delta = idle2 - idle1
    if total_delta <= 0:
        return 0.0
    usage = (1.0 - (idle_delta / total_delta)) * 100.0
    return round(max(0.0, min(100.0, usage)), 1)


def measure_memory() -> dict[str, float]:
    meminfo: dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as fh:
        for line in fh:
            if ":" not in line:
                continue
            key, rest = line.split(":", 1)
            fields = rest.strip().split()
            if fields and fields[0].isdigit():
                meminfo[key] = int(fields[0])  # kB

    total_kb = meminfo.get("MemTotal", 1)
    avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
    used_kb = max(0, total_kb - avail_kb)
    swap_total_kb = meminfo.get("SwapTotal", 0)
    swap_free_kb = meminfo.get("SwapFree", 0)
    swap_used_kb = max(0, swap_total_kb - swap_free_kb)

    kb_to_gib = 1024.0 * 1024.0
    return {
        "total_gib": round(total_kb / kb_to_gib, 1),
        "used_gib": round(used_kb / kb_to_gib, 1),
        "avail_gib": round(avail_kb / kb_to_gib, 1),
        "used_pct": round((used_kb / total_kb) * 100.0, 1),
        "swap_total_gib": round(swap_total_kb / kb_to_gib, 1),
        "swap_used_gib": round(swap_used_kb / kb_to_gib, 1),
        "swap_pct": round((swap_used_kb / swap_total_kb) * 100.0, 1) if swap_total_kb > 0 else 0.0,
    }


def measure_disks(mountpoints: list[str]) -> list[dict[str, Any]]:
    results = []
    for mp in mountpoints:
        try:
            usage = shutil.disk_usage(mp)
            pct = round((usage.used / usage.total) * 100.0, 1) if usage.total > 0 else 0.0
            results.append(
                {
                    "mount": mp,
                    "used_gb": round(usage.used / (1024**3), 1),
                    "total_gb": round(usage.total / (1024**3), 1),
                    "free_gb": round(usage.free / (1024**3), 1),
                    "used_pct": pct,
                }
            )
        except OSError:
            continue
    return results


def get_load_average() -> tuple[float, float, float]:
    try:
        l1, l5, l15 = os.getloadavg()
        return round(l1, 2), round(l5, 2), round(l15, 2)
    except OSError:
        return 0.0, 0.0, 0.0


def _run_cmd(cmd: list[str], timeout: int = 8) -> str:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.stdout
    except Exception:
        return ""


def get_top_processes(sort_by: str = "cpu", limit: int = 5) -> list[dict[str, Any]]:
    sort_flag = "-%cpu" if sort_by == "cpu" else "-%mem"
    out = _run_cmd(
        ["ps", "-eo", "pid,user,%cpu,%mem,rss,comm,args", f"--sort={sort_flag}"],
        timeout=6,
    )
    procs: list[dict[str, Any]] = []
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 6)
        if len(parts) < 6:
            continue
        pid, user, cpu, mem, rss, comm = parts[:6]
        args = parts[6] if len(parts) > 6 else comm
        if comm in ("ps", "monitor.py"):
            continue
        try:
            procs.append(
                {
                    "pid": pid,
                    "user": user,
                    "cpu": float(cpu),
                    "mem": float(mem),
                    "rss_mib": round(int(rss) / 1024.0, 1),
                    "comm": comm,
                    "args": args[:90],
                }
            )
        except ValueError:
            continue
        if len(procs) >= limit:
            break
    return procs


def get_docker_stats() -> list[dict[str, Any]]:
    out = _run_cmd(
        [
            "docker",
            "stats",
            "--no-stream",
            "--format",
            "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}",
        ],
        timeout=12,
    )
    containers: list[dict[str, Any]] = []
    for line in out.splitlines():
        parts = line.strip().split("\t")
        if len(parts) != 4:
            continue
        name, cpu_s, mem_usage, mem_pct_s = parts
        try:
            cpu_val = float(cpu_s.rstrip("%"))
            mem_val = float(mem_pct_s.rstrip("%"))
        except ValueError:
            continue
        containers.append(
            {
                "name": name,
                "cpu_pct": cpu_val,
                "mem_usage": mem_usage,
                "mem_pct": mem_val,
            }
        )
    return containers


def get_top_disk_consumers(mount: str, limit: int = 5) -> list[tuple[str, str]]:
    """Return top subdirectories consuming space on a mountpoint (fast, shallow)."""
    target = "/DATA/AppData" if mount == "/" and Path("/DATA/AppData").is_dir() else mount
    if mount == "/home" and Path.home().is_dir():
        target = str(Path.home())
    out_bytes = _run_cmd(["du", "-xbd", "1", target], timeout=10)
    entries: list[tuple[int, str, str]] = []
    if out_bytes:
        for line in out_bytes.splitlines():
            parts = line.strip().split("\t", 1)
            if len(parts) != 2 or not parts[0].isdigit():
                continue
            size_b = int(parts[0])
            path_s = parts[1]
            if path_s.rstrip("/") == target.rstrip("/"):
                continue
            size_gb = size_b / (1024**3)
            label = f"{size_gb:.1f}G" if size_gb >= 1.0 else f"{int(round(size_b / (1024**2)))}M"
            short_name = Path(path_s).name or path_s
            entries.append((size_b, label, f"{Path(target).name}/{short_name}" if target != "/" else path_s))
        entries.sort(key=lambda x: x[0], reverse=True)
        return [(lbl, p) for _, lbl, p in entries[:limit]]
    out = _run_cmd(["du", "-xhd", "1", target], timeout=10)
    results: list[tuple[str, str]] = []
    for line in out.splitlines():
        parts = line.strip().split("\t", 1)
        if len(parts) == 2 and parts[1].rstrip("/") != target.rstrip("/"):
            results.append((parts[0], parts[1]))
    return results[:limit]


def get_docker_disk_summary() -> list[tuple[str, str, str]]:
    out = _run_cmd(
        ["docker", "system", "df", "--format", "{{.Type}}\t{{.Size}}\t{{.Reclaimable}}"],
        timeout=8,
    )
    rows: list[tuple[str, str, str]] = []
    for line in out.splitlines():
        parts = line.strip().split("\t")
        if len(parts) == 3:
            recl = parts[2].split(" ", 1)[0]
            rows.append((parts[0], parts[1], recl))
    return rows


def get_problem_containers() -> list[dict[str, str]]:
    """Return Docker containers that are unhealthy or restarting."""
    out = _run_cmd(["docker", "ps", "--format", "{{.Names}}\t{{.Status}}"], timeout=8)
    problems: list[dict[str, str]] = []
    for line in out.splitlines():
        parts = line.strip().split("\t", 1)
        if len(parts) != 2:
            continue
        name, status = parts
        low = status.lower()
        if "unhealthy" in low or "restarting" in low:
            problems.append({"name": name, "status": status})
    return problems


def get_docker_container_counts() -> tuple[int, int, list[str]]:
    """Return (running_count, total_count, stopped_or_unhealthy_names)."""
    out = _run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}"], timeout=10)
    total = 0
    running = 0
    issues: list[str] = []
    for line in out.splitlines():
        parts = line.strip().split("\t")
        if len(parts) < 3:
            continue
        name, state, status = parts[0], parts[1].lower(), parts[2]
        total += 1
        if state == "running":
            running += 1
            if "unhealthy" in status.lower():
                issues.append(f"{name} (unhealthy)")
        else:
            issues.append(f"{name} ({state})")
    return running, total, issues


def get_system_boot_info() -> tuple[str, str]:
    """Return (boot_time_str, uptime_str) from /proc/uptime."""
    try:
        raw = Path("/proc/uptime").read_text(encoding="utf-8").split()[0]
        up_sec = int(float(raw))
    except Exception:
        return "-", "-"
    boot_ts = time.time() - up_sec
    boot_str = datetime.fromtimestamp(boot_ts).astimezone().strftime("%d %b %H:%M:%S %Z")
    days, rem = divmod(up_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days > 0:
        up_str = f"{days}d {hours}h {mins}m"
    elif hours > 0:
        up_str = f"{hours}h {mins}m"
    else:
        up_str = f"{mins}m {secs}s"
    return boot_str, up_str


def format_boot_alert(
    hostname: str,
    boot_str: str,
    uptime_str: str,
    cpu_pct: float,
    mem: dict[str, float],
    disks: list[dict[str, Any]],
    loadavg: tuple[float, float, float],
    docker_running: int,
    docker_total: int,
    docker_issues: list[str],
    simulated: bool = False,
) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    docker_dot = "🟢" if (docker_total > 0 and docker_running == docker_total and not docker_issues) else "🟡"
    rows = [
        f"Boot   : {boot_str}",
        f"Uptime : {uptime_str}",
        f"CPU    : {cpu_pct:5.1f}% {status_dot(cpu_pct)}  (load {loadavg[0]:.1f})",
        f"RAM    : {mem['used_pct']:5.1f}% {status_dot(mem['used_pct'])}  ({mem['used_gib']:.1f}/{mem['total_gib']:.1f}G)",
    ]
    for d in disks:
        lbl = "Disk / " if d["mount"] == "/" else ("Home   " if d["mount"] == "/home" else trunc(d["mount"], 7).ljust(7))
        rows.append(
            f"{lbl}: {d['used_pct']:5.1f}% {status_dot(d['used_pct'])}  ({int(round(d['used_gb']))}/{int(round(d['total_gb']))}G)"
        )
    if docker_total > 0:
        rows.append(f"Docker : {docker_running}/{docker_total} running {docker_dot}")

    lines = [
        f"🔄 <b>{sim_tag}SERVER BARU SAJA BOOT / RESTART</b>",
        f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
        "",
        "<pre>" + html.escape("\n".join(rows)) + "</pre>",
    ]
    if docker_issues:
        lines.append("")
        lines.append("⚠️ <b>Container Perlu Dicek</b>")
        for item in docker_issues[:5]:
            lines.append(f"• <code>{html.escape(item)}</code>")
    lines.extend(["", "✅ Monitoring otomatis sudah kembali aktif."])
    return "\n".join(lines)


def _build_metrics_box(
    cpu_pct: float,
    mem: dict[str, float],
    disks: list[dict[str, Any]],
    loadavg: tuple[float, float, float] | None = None,
) -> str:
    rows = [
        f"CPU    : {cpu_pct:5.1f}% {status_dot(cpu_pct)}"
        + (f"  (load {loadavg[0]:.1f})" if loadavg else ""),
        f"RAM    : {mem['used_pct']:5.1f}% {status_dot(mem['used_pct'])}  ({mem['used_gib']:.1f}/{mem['total_gib']:.1f}G)",
        f"Swap   : {mem['swap_pct']:5.1f}% {status_dot(mem['swap_pct'])}  ({mem['swap_used_gib']:.1f}/{mem['swap_total_gib']:.1f}G)",
    ]
    for d in disks:
        if d["mount"] == "/":
            lbl = "Disk / "
        elif d["mount"] == "/home":
            lbl = "Home   "
        else:
            lbl = trunc(d["mount"], 7).ljust(7)
        rows.append(
            f"{lbl}: {d['used_pct']:5.1f}% {status_dot(d['used_pct'])}  ({int(round(d['used_gb']))}/{int(round(d['total_gb']))}G)"
        )
    return "<pre>" + html.escape("\n".join(rows)) + "</pre>"


def build_root_cause_summary(
    cpu_triggered: bool,
    ram_triggered: bool,
    swap_triggered: bool,
    disk_alerts: list[dict[str, Any]],
    cpu_pct: float,
    mem: dict[str, float],
    loadavg: tuple[float, float, float],
    top_cpu_procs: list[dict[str, Any]],
    top_mem_procs: list[dict[str, Any]],
    docker_stats: list[dict[str, Any]],
    disk_culprits: dict[str, list[tuple[str, str]]],
) -> list[str]:
    """Generate concise, mobile-friendly Indonesian root-cause bullets."""
    reasons: list[str] = []
    cores = os.cpu_count() or 1

    if cpu_triggered:
        top_c = sorted(docker_stats, key=lambda x: x["cpu_pct"], reverse=True)
        if top_c and top_c[0]["cpu_pct"] >= 20.0:
            c0 = top_c[0]
            reasons.append(f"Docker <code>{html.escape(c0['name'])}</code> memakai <b>{c0['cpu_pct']}% CPU</b>")
        if top_cpu_procs:
            p0 = top_cpu_procs[0]
            reasons.append(
                f"Proses <code>{html.escape(p0['comm'])}</code> (PID {p0['pid']}) memakai <b>{p0['cpu']}% CPU</b>"
            )
        if loadavg[0] > cores * 1.5:
            reasons.append(f"Antrean CPU padat (load <b>{loadavg[0]}</b> pada {cores} thread)")

    if ram_triggered or swap_triggered:
        top_m = sorted(docker_stats, key=lambda x: x["mem_pct"], reverse=True)
        if top_m and top_m[0]["mem_pct"] >= 5.0:
            m0 = top_m[0]
            reasons.append(
                f"Docker <code>{html.escape(m0['name'])}</code> memakai <b>{compact_docker_mem(m0['mem_usage'])}</b> ({m0['mem_pct']}%)"
            )
        if top_mem_procs:
            p0 = top_mem_procs[0]
            reasons.append(
                f"Proses <code>{html.escape(p0['comm'])}</code> (PID {p0['pid']}) memakai <b>{compact_mem_mib(p0['rss_mib'])}</b> ({p0['mem']}%)"
            )
        if swap_triggered or mem["swap_used_gib"] >= 5.0:
            reasons.append(
                f"Swap terpakai <b>{mem['swap_used_gib']:.1f}/{mem['swap_total_gib']:.1f}G ({mem['swap_pct']}%)</b> — risiko OOM"
            )

    for d in disk_alerts:
        culprits = disk_culprits.get(d["mount"], [])
        if culprits:
            top_size, top_path = culprits[0]
            reasons.append(
                f"Partisi <code>{html.escape(d['mount'])}</code> sisa <b>{d['free_gb']}G</b> — terbesar <code>{html.escape(top_path)}</code> ({html.escape(top_size)})"
            )
        else:
            reasons.append(
                f"Partisi <code>{html.escape(d['mount'])}</code> penuh <b>{d['used_pct']}%</b> (sisa {d['free_gb']}G)"
            )

    if not reasons:
        reasons.append(f"Beban akumulatif tinggi (CPU {cpu_pct}%, RAM {mem['used_pct']}%)")
    return reasons


def format_resource_alert(
    hostname: str,
    cpu_pct: float,
    mem: dict[str, float],
    disks: list[dict[str, Any]],
    loadavg: tuple[float, float, float],
    cpu_triggered: bool,
    ram_triggered: bool,
    disk_alerts: list[dict[str, Any]],
    top_cpu_procs: list[dict[str, Any]],
    top_mem_procs: list[dict[str, Any]],
    docker_stats: list[dict[str, Any]],
    swap_triggered: bool = False,
    disk_culprits: dict[str, list[tuple[str, str]]] | None = None,
    docker_disk_summary: list[tuple[str, str, str]] | None = None,
    simulated: bool = False,
) -> str:
    disk_culprits = disk_culprits or {}
    docker_disk_summary = docker_disk_summary or []

    # Focused alert title based on what actually triggered
    trigger_labels = []
    if cpu_triggered:
        trigger_labels.append("CPU")
    if ram_triggered:
        trigger_labels.append("RAM")
    if swap_triggered:
        trigger_labels.append("SWAP")
    if disk_alerts:
        trigger_labels.append("STORAGE")

    sim_tag = "[SIMULASI] " if simulated else ""
    title_target = " + ".join(trigger_labels) if trigger_labels else "RESOURCE"
    lines = [
        f"🔴 <b>{sim_tag}ALERT {html.escape(title_target)} ≥ 90%</b>",
        f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
        "",
        _build_metrics_box(cpu_pct, mem, disks, loadavg),
    ]

    reasons = build_root_cause_summary(
        cpu_triggered,
        ram_triggered,
        swap_triggered,
        disk_alerts,
        cpu_pct,
        mem,
        loadavg,
        top_cpu_procs,
        top_mem_procs,
        docker_stats,
        disk_culprits,
    )
    lines.append("")
    lines.append("🔍 <b>Penyebab Utama</b>")
    for r in reasons:
        lines.append(f"• {r}")

    if cpu_triggered:
        if docker_stats:
            top_dc_cpu = sorted(docker_stats, key=lambda x: x["cpu_pct"], reverse=True)[:5]
            tbl = [f"{'CONTAINER':<16} {'CPU':>6} {'RAM':>5}"]
            for c in top_dc_cpu:
                tbl.append(f"{trunc(c['name'], 16):<16} {c['cpu_pct']:5.1f}% {compact_docker_mem(c['mem_usage']):>5}")
            lines.extend(["", "🐳 <b>Top 5 Docker (CPU)</b>", "<pre>" + html.escape("\n".join(tbl)) + "</pre>"])
        if top_cpu_procs:
            tbl = [f"{'PROSES':<11} {'PID':>7} {'CPU':>6} {'RAM':>5}"]
            for p in top_cpu_procs:
                tbl.append(
                    f"{trunc(p['comm'], 11):<11} {p['pid']:>7} {p['cpu']:5.1f}% {compact_mem_mib(p['rss_mib']):>5}"
                )
            lines.extend(["", "🔥 <b>Top 5 Proses OS (CPU)</b>", "<pre>" + html.escape("\n".join(tbl)) + "</pre>"])

    if ram_triggered or swap_triggered:
        if docker_stats:
            top_dc_mem = sorted(docker_stats, key=lambda x: x["mem_pct"], reverse=True)[:5]
            tbl = [f"{'CONTAINER':<16} {'RAM':>5} {'MEM%':>6}"]
            for c in top_dc_mem:
                tbl.append(f"{trunc(c['name'], 16):<16} {compact_docker_mem(c['mem_usage']):>5} {c['mem_pct']:5.1f}%")
            lines.extend(["", "🐳 <b>Top 5 Docker (RAM)</b>", "<pre>" + html.escape("\n".join(tbl)) + "</pre>"])
        if top_mem_procs:
            tbl = [f"{'PROSES':<11} {'PID':>7} {'RAM':>5} {'MEM%':>6}"]
            for p in top_mem_procs:
                tbl.append(
                    f"{trunc(p['comm'], 11):<11} {p['pid']:>7} {compact_mem_mib(p['rss_mib']):>5} {p['mem']:5.1f}%"
                )
            lines.extend(["", "🧠 <b>Top 5 Proses OS (RAM)</b>", "<pre>" + html.escape("\n".join(tbl)) + "</pre>"])

    if disk_alerts:
        for d in disk_alerts:
            culprits = disk_culprits.get(d["mount"], [])
            if culprits:
                tbl = ["SIZE    FOLDER"]
                for size_lbl, path_s in culprits:
                    tbl.append(f"{size_lbl:<7} {trunc(path_s, 26)}")
                lines.extend(
                    [
                        "",
                        f"💾 <b>Top Folder di <code>{html.escape(d['mount'])}</code></b>",
                        "<pre>" + html.escape("\n".join(tbl)) + "</pre>",
                    ]
                )
        if docker_disk_summary:
            name_map = {
                "Images": "Images",
                "Containers": "Containers",
                "Local Volumes": "Volumes",
                "Build Cache": "Cache",
            }
            tbl = [f"{'TIPE':<10} {'SIZE':>8} {'RECLAIM':>8}"]
            for dtype, dsize, drecl in docker_disk_summary:
                label = name_map.get(dtype, trunc(dtype, 10))
                tbl.append(f"{label:<10} {dsize:>8} {drecl:>8}")
            lines.extend(["", "🐳 <b>Storage Docker</b>", "<pre>" + html.escape("\n".join(tbl)) + "</pre>"])

    return "\n".join(lines)


def format_docker_problem_alert(
    hostname: str, problems: list[dict[str, str]], simulated: bool = False
) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    tbl = [f"{'CONTAINER':<15} STATUS"]
    for p in problems:
        st = p["status"].replace(" (unhealthy)", " [unhealthy]")
        if "unhealthy" in st.lower():
            st = "unhealthy"
        elif "restarting" in st.lower():
            st = "restarting"
        tbl.append(f"{trunc(p['name'], 15):<15} {trunc(st, 16)}")
    first_name = problems[0]["name"] if problems else "container"
    lines = [
        f"🐳 <b>{sim_tag}ALERT DOCKER BERMASALAH</b>",
        f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
        "",
        f"Terdeteksi <b>{len(problems)} container</b> unhealthy / restarting:",
        "<pre>" + html.escape("\n".join(tbl)) + "</pre>",
        "",
        "⚡ <b>Cek Log Cepat</b>",
        f"<pre>docker logs --tail 50 {html.escape(first_name)}</pre>",
    ]
    return "\n".join(lines)


def format_recovery_alert(
    hostname: str,
    recovered_items: list[str],
    cpu_pct: float,
    mem: dict[str, float],
    disks: list[dict[str, Any]],
    simulated: bool = False,
) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    return "\n".join(
        [
            f"✅ <b>{sim_tag}SERVER KEMBALI NORMAL</b>",
            f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
            "",
            f"Pulih: <b>{html.escape(', '.join(recovered_items))}</b>",
            _build_metrics_box(cpu_pct, mem, disks),
        ]
    )


def check_resources(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    """Check CPU, RAM, Swap, Disk, and Docker health independently (OR logic); return sent messages."""
    messages: list[str] = []
    now_ts = time.time()
    rstate = state["resource"]

    cpu_pct = measure_cpu_percent(cfg["cpu_sample_sec"])
    mem = measure_memory()
    disks = measure_disks(["/", "/home"])
    loadavg = get_load_average()

    cpu_high = cpu_pct >= cfg["cpu_threshold"]
    ram_high = mem["used_pct"] >= cfg["ram_threshold"]
    swap_high = mem["swap_total_gib"] > 0 and mem["swap_pct"] >= cfg["swap_threshold"]
    disk_alerts = [d for d in disks if d["used_pct"] >= cfg["disk_threshold"]]
    disk_high = len(disk_alerts) > 0

    cooldown = cfg["resource_cooldown_sec"]
    should_alert_cpu = cpu_high and (
        not rstate["cpu_alert_active"] or (now_ts - rstate["last_cpu_alert_ts"] >= cooldown)
    )
    should_alert_ram = ram_high and (
        not rstate["ram_alert_active"] or (now_ts - rstate["last_ram_alert_ts"] >= cooldown)
    )
    should_alert_swap = swap_high and (
        not rstate["swap_alert_active"] or (now_ts - rstate["last_swap_alert_ts"] >= cooldown)
    )
    should_alert_disk = disk_high and (
        not rstate["disk_alert_active"] or (now_ts - rstate["last_disk_alert_ts"] >= cooldown)
    )

    if should_alert_cpu or should_alert_ram or should_alert_swap or should_alert_disk:
        top_cpu = get_top_processes("cpu", 5) if cpu_high else []
        top_mem = get_top_processes("mem", 5) if (ram_high or swap_high) else []
        docker_stats = get_docker_stats() if (cpu_high or ram_high or swap_high) else []
        disk_culprits = {d["mount"]: get_top_disk_consumers(d["mount"], 5) for d in disk_alerts}
        docker_disk_summary = get_docker_disk_summary() if disk_high else []
        msg = format_resource_alert(
            hostname=cfg["hostname"],
            cpu_pct=cpu_pct,
            mem=mem,
            disks=disks,
            loadavg=loadavg,
            cpu_triggered=cpu_high,
            ram_triggered=ram_high,
            swap_triggered=swap_high,
            disk_alerts=disk_alerts,
            top_cpu_procs=top_cpu,
            top_mem_procs=top_mem,
            docker_stats=docker_stats,
            disk_culprits=disk_culprits,
            docker_disk_summary=docker_disk_summary,
        )
        send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
        messages.append(msg)
        if not dry_run:
            if cpu_high:
                rstate["cpu_alert_active"] = True
                rstate["last_cpu_alert_ts"] = now_ts
            if ram_high:
                rstate["ram_alert_active"] = True
                rstate["last_ram_alert_ts"] = now_ts
            if swap_high:
                rstate["swap_alert_active"] = True
                rstate["last_swap_alert_ts"] = now_ts
            if disk_high:
                rstate["disk_alert_active"] = True
                rstate["last_disk_alert_ts"] = now_ts

    # Recovery notification when active alerts drop cleanly below recovery_threshold
    recovered = []
    rec_thresh = cfg["recovery_threshold"]
    if rstate["cpu_alert_active"] and cpu_pct < rec_thresh:
        recovered.append(f"CPU ({cpu_pct}%)")
        if not dry_run:
            rstate["cpu_alert_active"] = False
    if rstate["ram_alert_active"] and mem["used_pct"] < rec_thresh:
        recovered.append(f"RAM ({mem['used_pct']}%)")
        if not dry_run:
            rstate["ram_alert_active"] = False
    if rstate["swap_alert_active"] and mem["swap_pct"] < rec_thresh:
        recovered.append(f"Swap ({mem['swap_pct']}%)")
        if not dry_run:
            rstate["swap_alert_active"] = False
    if rstate["disk_alert_active"] and all(d["used_pct"] < rec_thresh for d in disks):
        recovered.append("Storage")
        if not dry_run:
            rstate["disk_alert_active"] = False

    if recovered:
        rec_msg = format_recovery_alert(cfg["hostname"], recovered, cpu_pct, mem, disks)
        send_telegram(cfg["bot_token"], cfg["chat_id"], rec_msg, dry_run=dry_run)
        messages.append(rec_msg)

    # Docker unhealthy / restarting container watch
    problems = get_problem_containers()
    problem_names = sorted(p["name"] for p in problems)
    prev_names = sorted(rstate.get("last_unhealthy_containers", []))
    if problems:
        new_problem = problem_names != prev_names
        if new_problem or not rstate["docker_alert_active"] or (now_ts - rstate["last_docker_alert_ts"] >= cooldown):
            d_msg = format_docker_problem_alert(cfg["hostname"], problems)
            send_telegram(cfg["bot_token"], cfg["chat_id"], d_msg, dry_run=dry_run)
            messages.append(d_msg)
            if not dry_run:
                rstate["docker_alert_active"] = True
                rstate["last_docker_alert_ts"] = now_ts
                rstate["last_unhealthy_containers"] = problem_names
    elif rstate.get("docker_alert_active"):
        rec_d_msg = "\n".join(
            [
                "✅ <b>DOCKER KEMBALI SEHAT</b>",
                f"🖥️ <code>{html.escape(cfg['hostname'])}</code> · {html.escape(now_short_str())}",
                "",
                "Semua container Docker kembali normal (0 unhealthy / restarting).",
            ]
        )
        send_telegram(cfg["bot_token"], cfg["chat_id"], rec_d_msg, dry_run=dry_run)
        messages.append(rec_d_msg)
        if not dry_run:
            rstate["docker_alert_active"] = False
            rstate["last_unhealthy_containers"] = []

    return messages


# ==============================================================================
# SSH Brute-Force & Suspicious Successful Login Detection
# ==============================================================================


def parse_sshd_line(line: str, reference_year: int | None = None) -> dict[str, Any] | None:
    """Parse an sshd line from /var/log/auth.log into a structured event dict."""
    ts: float | None = None
    pid: str = ""
    msg: str = ""

    m_iso = ISO_TS_RE.match(line)
    if m_iso:
        ts_str = m_iso.group("ts").replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(ts_str)
            ts = dt.timestamp()
        except ValueError:
            return None
        pid = m_iso.group("pid")
        msg = m_iso.group("msg")
    else:
        m_sys = SYSLOG_TS_RE.match(line)
        if not m_sys:
            return None
        year = reference_year or datetime.now().year
        try:
            dt = datetime.strptime(f"{year} {m_sys.group('ts')}", "%Y %b %d %H:%M:%S")
            ts = dt.astimezone().timestamp()
        except ValueError:
            return None
        pid = m_sys.group("pid")
        msg = m_sys.group("msg")

    m_acc = ACCEPTED_RE.match(msg)
    if m_acc:
        return {
            "type": "accepted",
            "ts": ts,
            "pid": pid,
            "method": m_acc.group("method"),
            "user": m_acc.group("user"),
            "ip": m_acc.group("ip"),
            "port": m_acc.group("port"),
        }

    m_fail = FAILED_AUTH_RE.match(msg)
    if m_fail:
        return {
            "type": "failed",
            "subtype": f"failed_{m_fail.group('method')}",
            "ts": ts,
            "pid": pid,
            "user": m_fail.group("user"),
            "ip": m_fail.group("ip"),
            "port": m_fail.group("port"),
        }

    m_inv = INVALID_USER_RE.match(msg)
    if m_inv:
        return {
            "type": "failed",
            "subtype": "invalid_user",
            "ts": ts,
            "pid": pid,
            "user": m_inv.group("user"),
            "ip": m_inv.group("ip"),
            "port": m_inv.group("port"),
        }

    m_max = MAX_AUTH_RE.match(msg)
    if m_max:
        return {
            "type": "failed",
            "subtype": "max_auth_exceeded",
            "ts": ts,
            "pid": pid,
            "user": m_max.group("user"),
            "ip": m_max.group("ip"),
            "port": m_max.group("port"),
        }

    return None


def max_sliding_window_count(timestamps: list[float], window_sec: float) -> tuple[int, list[float]]:
    """Return (max_count, timestamps_in_best_window) within any window_sec span."""
    if not timestamps:
        return 0, []
    ordered = sorted(timestamps)
    best_count = 0
    best_slice: list[float] = []
    left = 0
    for right in range(len(ordered)):
        while ordered[right] - ordered[left] > window_sec:
            left += 1
        count = right - left + 1
        if count >= best_count:
            best_count = count
            best_slice = ordered[left : right + 1]
    return best_count, best_slice


def format_bruteforce_alert(
    hostname: str,
    ip: str,
    count: int,
    span_sec: int,
    max_fails: int,
    window_sec: int,
    users: list[str],
    multi_ips: list[str] | None = None,
    simulated: bool = False,
) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    if multi_ips:
        title = f"🛡️ <b>{sim_tag}ALERT SSH BRUTE-FORCE (MULTI-IP)</b>"
        box = [
            f"Total Gagal: {count}x dalam {span_sec} dtk",
            f"Batas      : >{max_fails}x / {window_sec} dtk",
            f"Jumlah IP  : {len(multi_ips)} IP",
            f"Daftar IP  : {trunc(', '.join(multi_ips[:4]), 22)}",
            f"Target User: {trunc(', '.join(users[:4]), 22)}",
            "Login OK   : Tidak ada",
        ]
        cmd = "grep 'Failed password' /var/log/auth.log | tail -n 15"
    else:
        title = f"🛡️ <b>{sim_tag}ALERT SSH BRUTE-FORCE</b>"
        box = [
            f"IP Sumber  : {ip}",
            f"Gagal      : {count}x dalam {span_sec} dtk",
            f"Batas      : >{max_fails}x / {window_sec} dtk",
            f"Target User: {trunc(', '.join(users[:5]), 22)}",
            "Login OK   : Tidak ada",
        ]
        cmd = f"sudo ufw deny from {ip}"

    return "\n".join(
        [
            title,
            f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
            "",
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            "⚡ <b>Tindakan Cepat</b>",
            f"<pre>{html.escape(cmd)}</pre>",
        ]
    )


def is_trusted_ssh_ip(ip_str: str, trusted_cidrs: list[str]) -> bool:
    """Return True if ip_str belongs to any trusted CIDR (e.g. Tailscale 100.64.0.0/10)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for cidr in trusted_cidrs:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def format_foreign_ssh_login_alert(
    hostname: str,
    user: str,
    method: str,
    ip: str,
    port: str,
    login_time_str: str,
    simulated: bool = False,
) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    box = [
        f"IP Sumber  : {ip}:{port}",
        f"User       : {user}",
        f"Metode     : {method}",
        f"Waktu      : {login_time_str}",
        "Jaringan   : NON-TAILSCALE ⚠️",
    ]
    cmds = f"who\nlast -n 5\nsudo ufw deny from {ip}"
    return "\n".join(
        [
            f"🔑 <b>{sim_tag}ALERT LOGIN SSH (IP ASING)</b>",
            f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
            "",
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            "ℹ️ Login SSH berhasil dari luar jaringan Tailscale.",
            "",
            "⚡ <b>Cek Cepat</b>",
            f"<pre>{html.escape(cmds)}</pre>",
        ]
    )


def format_compromise_alert(
    hostname: str,
    severity_title: str,
    user: str,
    method: str,
    ip: str,
    port: str,
    login_time_str: str,
    fail_summary: str,
    detail_note: str,
    simulated: bool = False,
) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    if severity_title.startswith(("🆘 ", "⚠️ ")):
        icon, rest = severity_title.split(" ", 1)
        header = f"{icon} <b>{sim_tag}{html.escape(rest)}</b>"
    else:
        header = f"<b>{sim_tag}{html.escape(severity_title)}</b>"
    box = [
        f"IP Sumber  : {ip}:{port}",
        f"User       : {user}",
        f"Metode     : {method}",
        f"Waktu      : {login_time_str}",
        f"Gagal Sblm : {fail_summary}",
        "Status     : BERHASIL LOGIN!",
    ]
    cmds = f"who\nlast -n 5\nsudo ufw deny from {ip}"
    return "\n".join(
        [
            header,
            f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
            "",
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            f"⚠️ {html.escape(detail_note)}",
            "",
            "⚡ <b>Cek &amp; Blokir Segera</b>",
            f"<pre>{html.escape(cmds)}</pre>",
        ]
    )


def analyze_auth_events(
    new_events: list[dict[str, Any]],
    auth_state: dict[str, Any],
    cfg: dict[str, Any],
    now_ts: float | None = None,
) -> list[str]:
    """
    Evaluate new SSH events against brute-force and sudden-success rules.
    Mutates auth_state in place and returns HTML alert strings to send.
    """
    now_ts = now_ts if now_ts is not None else time.time()
    lookback = max(cfg["success_after_fail_window_sec"], cfg["bruteforce_window_sec"], 900)
    window_sec = cfg["bruteforce_window_sec"]
    max_fails = cfg["bruteforce_max_fails"]
    cooldown = cfg["bruteforce_cooldown_sec"]

    recent_fails: list[dict[str, Any]] = [
        ev for ev in auth_state.get("recent_fails", []) if now_ts - ev["ts"] <= lookback
    ]
    ip_cooldowns: dict[str, float] = {
        ip: ts for ip, ts in auth_state.get("ip_cooldowns", {}).items() if now_ts - ts <= cooldown * 2
    }

    alerts: list[str] = []
    new_fail_ips: set[str] = set()
    new_fail_added = False
    accepted_events: list[dict[str, Any]] = []
    seen_invalid_pids: dict[tuple[str, str], float] = {}

    for ev in new_events:
        if ev["type"] == "failed":
            key = (ev["pid"], ev["ip"])
            if ev.get("subtype") == "invalid_user":
                seen_invalid_pids[key] = ev["ts"]
                recent_fails.append(ev)
                new_fail_ips.add(ev["ip"])
                new_fail_added = True
            elif ev.get("subtype", "").startswith("failed_"):
                prev_inv_ts = seen_invalid_pids.get(key)
                if prev_inv_ts is not None and abs(ev["ts"] - prev_inv_ts) <= 2.0:
                    continue
                recent_fails.append(ev)
                new_fail_ips.add(ev["ip"])
                new_fail_added = True
            else:
                recent_fails.append(ev)
                new_fail_ips.add(ev["ip"])
                new_fail_added = True
        elif ev["type"] == "accepted":
            accepted_events.append(ev)

    # 1. Per-IP brute force (> max_fails within window_sec)
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in recent_fails:
        by_ip[ev["ip"]].append(ev)

    bruteforce_triggered_ips: set[str] = set()
    for ip in sorted(new_fail_ips):
        evs = by_ip[ip]
        count, best_ts = max_sliding_window_count([e["ts"] for e in evs], window_sec)
        if count > max_fails:
            bruteforce_triggered_ips.add(ip)
            auth_state["last_bruteforce_ts"] = max(auth_state.get("last_bruteforce_ts", 0.0), best_ts[-1])
            last_sent = ip_cooldowns.get(ip, 0.0)
            if now_ts - last_sent >= cooldown:
                users = sorted({e["user"] for e in evs if best_ts[0] <= e["ts"] <= best_ts[-1]})
                span_sec = max(1, int(round(best_ts[-1] - best_ts[0])))
                alerts.append(
                    format_bruteforce_alert(
                        hostname=cfg["hostname"],
                        ip=ip,
                        count=count,
                        span_sec=span_sec,
                        max_fails=max_fails,
                        window_sec=window_sec,
                        users=users,
                    )
                )
                ip_cooldowns[ip] = now_ts

    # 2. Distributed brute force (> max_fails total across multiple IPs within window_sec)
    if new_fail_added and len(by_ip) > 1:
        all_count, all_best_ts = max_sliding_window_count([e["ts"] for e in recent_fails], window_sec)
        if all_count > max_fails:
            win_events = [e for e in recent_fails if all_best_ts[0] <= e["ts"] <= all_best_ts[-1]]
            win_ips = sorted({e["ip"] for e in win_events})
            if len(win_ips) > 1 and not set(win_ips).issubset(bruteforce_triggered_ips):
                auth_state["last_bruteforce_ts"] = max(
                    auth_state.get("last_bruteforce_ts", 0.0), all_best_ts[-1]
                )
                last_global = auth_state.get("global_bruteforce_cooldown_ts", 0.0)
                if now_ts - last_global >= cooldown:
                    users = sorted({e["user"] for e in win_events})
                    span_sec = max(1, int(round(all_best_ts[-1] - all_best_ts[0])))
                    alerts.append(
                        format_bruteforce_alert(
                            hostname=cfg["hostname"],
                            ip=win_ips[0],
                            count=all_count,
                            span_sec=span_sec,
                            max_fails=max_fails,
                            window_sec=window_sec,
                            users=users,
                            multi_ips=win_ips,
                        )
                    )
                    auth_state["global_bruteforce_cooldown_ts"] = now_ts

    # 3. CRITICAL: Successful SSH login after failed attempts or recent brute-force wave (NO cooldown!)
    for acc in accepted_events:
        acc_ts = acc["ts"]
        acc_ip = acc["ip"]

        same_ip_fails = [
            e
            for e in recent_fails
            if e["ip"] == acc_ip
            and 0 <= (acc_ts - e["ts"]) <= cfg["success_after_fail_window_sec"]
        ]
        same_ip_1m_count, _ = max_sliding_window_count(
            [e["ts"] for e in same_ip_fails], window_sec
        )

        recent_any_fails = [
            e for e in recent_fails if 0 <= (acc_ts - e["ts"]) <= 600
        ]
        any_1m_count, _ = max_sliding_window_count(
            [e["ts"] for e in recent_any_fails], window_sec
        )
        wave_recently = (
            any_1m_count > max_fails
            or (0 <= (acc_ts - auth_state.get("last_bruteforce_ts", 0.0)) <= 600)
        )

        if len(same_ip_fails) > 0 or wave_recently:
            if same_ip_1m_count > max_fails or len(same_ip_fails) >= max_fails:
                severity = "🆘 CRITICAL: BRUTE-FORCE BERHASIL LOGIN!"
                fail_sum = f"{len(same_ip_fails)}x (puncak {same_ip_1m_count}x/{window_sec}d)"
                note = "IP ini melakukan brute-force lalu tiba-tiba berhasil login ke server!"
            elif len(same_ip_fails) > 0:
                severity = "⚠️ LOGIN BERHASIL PASCA PERCOBAAN GAGAL"
                fail_sum = f"{len(same_ip_fails)}x dalam 15 menit"
                note = "IP ini sempat gagal login sebelumnya lalu berhasil masuk."
            else:
                severity = "🆘 CRITICAL: LOGIN SAAT GELOMBANG BRUTE-FORCE!"
                fail_sum = f"Wave >{max_fails}x/{window_sec}d (IP lain)"
                note = "Terjadi login berhasil tidak lama setelah gelombang brute-force SSH."

            login_time_str = datetime.fromtimestamp(acc_ts).astimezone().strftime("%H:%M:%S %Z")
            alerts.append(
                format_compromise_alert(
                    hostname=cfg["hostname"],
                    severity_title=severity,
                    user=acc["user"],
                    method=acc["method"],
                    ip=acc_ip,
                    port=acc["port"],
                    login_time_str=login_time_str,
                    fail_summary=fail_sum,
                    detail_note=note,
                )
            )
        elif cfg.get("alert_foreign_ssh", True) and not is_trusted_ssh_ip(
            acc_ip, cfg.get("trusted_ssh_cidrs", ["100.64.0.0/10", "127.0.0.0/8", "::1/128"])
        ):
            login_time_str = datetime.fromtimestamp(acc_ts).astimezone().strftime("%H:%M:%S %Z")
            alerts.append(
                format_foreign_ssh_login_alert(
                    hostname=cfg["hostname"],
                    user=acc["user"],
                    method=acc["method"],
                    ip=acc_ip,
                    port=acc["port"],
                    login_time_str=login_time_str,
                )
            )

    auth_state["recent_fails"] = recent_fails
    auth_state["ip_cooldowns"] = ip_cooldowns
    return alerts


def check_ssh_auth(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    """Read new /var/log/auth.log lines incrementally and send alerts if triggered."""
    log_path: Path = cfg["auth_log_path"]
    if not log_path.is_file():
        return []

    auth_state = state["auth"]
    try:
        st = log_path.stat()
    except OSError:
        return []

    inode = st.st_ino
    size = st.st_size
    prev_inode = auth_state.get("inode")
    prev_offset = int(auth_state.get("offset", 0))

    if prev_inode is None:
        if not dry_run:
            auth_state["inode"] = inode
            auth_state["offset"] = size
        return []

    if prev_inode != inode or size < prev_offset:
        prev_offset = 0

    if size == prev_offset:
        return []

    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            fh.seek(prev_offset)
            new_lines = fh.readlines()
            new_offset = fh.tell()
    except OSError:
        return []

    events: list[dict[str, Any]] = []
    for line in new_lines:
        if "sshd[" not in line:
            continue
        ev = parse_sshd_line(line)
        if ev:
            events.append(ev)

    working_state = json.loads(json.dumps(auth_state)) if dry_run else auth_state
    alerts = analyze_auth_events(events, working_state, cfg)

    if not dry_run:
        auth_state["inode"] = inode
        auth_state["offset"] = new_offset

    for alert in alerts:
        send_telegram(cfg["bot_token"], cfg["chat_id"], alert, dry_run=dry_run)

    return alerts


# ==============================================================================
# Daily Backup Monitor & Weekly Digest
# ==============================================================================


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for root, _, files in os.walk(path):
        for fname in files:
            try:
                total += (Path(root) / fname).stat().st_size
            except OSError:
                continue
    return total


def _fmt_bytes(size_b: int) -> str:
    if size_b >= 1024**3:
        return f"{size_b / (1024**3):.1f}G"
    if size_b >= 1024**2:
        return f"{size_b / (1024**2):.1f}M"
    return f"{int(round(size_b / 1024))}K"


def inspect_backups(cfg: dict[str, Any], now_ts: float | None = None) -> dict[str, Any]:
    """Inspect daily Database & Config backups; return structured status & list of issues."""
    now_ts = now_ts if now_ts is not None else time.time()
    max_age_sec = cfg["backup_max_age_hours"] * 3600.0
    issues: list[str] = []

    # 1. Database backup (/DATA/AppData/_backups/databases)
    db_root: Path = cfg["db_backup_dir"]
    db_snaps_dir = db_root / "snapshots"
    db_log = db_root / "logs" / "backup.log"
    db_status: dict[str, Any] = {"ok": False, "latest": "-", "size": "-", "age_h": None, "errors": 0}

    snaps = sorted([p for p in db_snaps_dir.iterdir() if p.is_dir()]) if db_snaps_dir.is_dir() else []
    if not snaps:
        issues.append("Backup DB: belum ada folder snapshot")
    else:
        latest_snap = snaps[-1]
        mtime = latest_snap.stat().st_mtime
        age_sec = max(0.0, now_ts - mtime)
        size_b = _dir_size_bytes(latest_snap)
        db_status.update(
            {
                "latest": latest_snap.name,
                "size": _fmt_bytes(size_b),
                "age_h": round(age_sec / 3600.0, 1),
            }
        )
        snap_ok = True
        if age_sec > max_age_sec:
            issues.append(f"Backup DB usang ({db_status['age_h']} jam lalu: {latest_snap.name})")
            snap_ok = False
        if size_b < 1024 * 1024:
            issues.append(f"Backup DB terlalu kecil/kosong ({db_status['size']})")
            snap_ok = False

        # Parse last "Backup finished | ... Errors: N" from log
        if db_log.is_file():
            log_lines = db_log.read_text(encoding="utf-8", errors="replace").splitlines()[-80:]
            for line in reversed(log_lines):
                m_err = re.search(r"Errors:\s*(\d+)", line)
                if m_err:
                    err_cnt = int(m_err.group(1))
                    db_status["errors"] = err_cnt
                    if err_cnt > 0:
                        issues.append(f"Backup DB mencatat {err_cnt} error di log terakhir")
                        snap_ok = False
                    break
        db_status["ok"] = snap_ok

    # 2. Config backup (/DATA/AppData/_backups/daily/mances-backup-*.tar.gz)
    cfg_root: Path = cfg["cfg_backup_dir"]
    cfg_daily = cfg_root / "daily"
    cfg_status: dict[str, Any] = {"ok": False, "latest": "-", "size": "-", "age_h": None}

    archives = sorted(cfg_daily.glob("*.tar.gz")) if cfg_daily.is_dir() else []
    if not archives:
        issues.append("Backup Config: belum ada arsip tar.gz")
    else:
        latest_arc = archives[-1]
        st = latest_arc.stat()
        age_sec = max(0.0, now_ts - st.st_mtime)
        cfg_status.update(
            {
                "latest": latest_arc.name,
                "size": _fmt_bytes(st.st_size),
                "age_h": round(age_sec / 3600.0, 1),
            }
        )
        arc_ok = True
        if age_sec > max_age_sec:
            issues.append(f"Backup Config usang ({cfg_status['age_h']} jam lalu)")
            arc_ok = False
        if st.st_size < 1024 * 1024:
            issues.append(f"Backup Config terlalu kecil/kosong ({cfg_status['size']})")
            arc_ok = False
        cfg_status["ok"] = arc_ok

    return {"ok": len(issues) == 0, "db": db_status, "cfg": cfg_status, "issues": issues}


def format_backup_alert(hostname: str, report: dict[str, Any], simulated: bool = False) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    ok = report["ok"]
    icon = "✅" if ok else "🚨"
    title = "STATUS BACKUP HARIAN OK" if ok else "ALERT BACKUP HARIAN GAGAL!"
    db = report["db"]
    cb = report["cfg"]

    db_mark = "🟢" if db["ok"] else "🔴"
    cb_mark = "🟢" if cb["ok"] else "🔴"
    db_age = f"{db['age_h']}j lalu" if db["age_h"] is not None else "-"
    cb_age = f"{cb['age_h']}j lalu" if cb["age_h"] is not None else "-"

    box = [
        f"DB Backup : {db_mark} {db['size']} ({db_age})",
        f"Cfg Backup: {cb_mark} {cb['size']} ({cb_age})",
        f"DB Errors : {db.get('errors', 0)}",
    ]
    lines = [
        f"{icon} <b>{sim_tag}{title}</b>",
        f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
        "",
        "<pre>" + html.escape("\n".join(box)) + "</pre>",
    ]
    if report["issues"]:
        lines.append("")
        lines.append("🔍 <b>Masalah Terdeteksi</b>")
        for item in report["issues"]:
            lines.append(f"• {html.escape(item)}")
        lines.extend(
            [
                "",
                "⚡ <b>Cek Log Backup</b>",
                "<pre>tail -n 30 /DATA/AppData/_backups/databases/logs/backup.log</pre>",
            ]
        )
    return "\n".join(lines)


def collect_ssh_log_stats(log_path: Path) -> dict[str, int]:
    """Quickly summarize failed SSH logins and unique IPs in current auth.log."""
    failed = 0
    accepted = 0
    fail_ips: set[str] = set()
    if not log_path.is_file():
        return {"failed": 0, "unique_fail_ips": 0, "accepted": 0}
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "sshd[" not in line:
                    continue
                ev = parse_sshd_line(line)
                if not ev:
                    continue
                if ev["type"] == "failed":
                    failed += 1
                    fail_ips.add(ev["ip"])
                elif ev["type"] == "accepted":
                    accepted += 1
    except OSError:
        pass
    return {"failed": failed, "unique_fail_ips": len(fail_ips), "accepted": accepted}


def format_weekly_digest(
    hostname: str,
    uptime_str: str,
    cpu_pct: float,
    mem: dict[str, float],
    disks: list[dict[str, Any]],
    loadavg: tuple[float, float, float],
    docker_running: int,
    docker_total: int,
    docker_issues: list[str],
    docker_disk: list[tuple[str, str, str]],
    backup_report: dict[str, Any],
    ssh_stats: dict[str, int],
    hc_enabled: bool,
    simulated: bool = False,
) -> str:
    sim_tag = "[SIMULASI] " if simulated else ""
    d_dot = "🟢" if (docker_total > 0 and docker_running == docker_total and not docker_issues) else "🟡"
    b_dot = "🟢" if backup_report["ok"] else "🔴"

    reclaim_img = "-"
    for dtype, _, drecl in docker_disk:
        if dtype == "Images":
            reclaim_img = drecl
            break

    box = [
        f"Uptime : {uptime_str}",
        f"CPU    : {cpu_pct:5.1f}% {status_dot(cpu_pct)}  (load {loadavg[0]:.1f})",
        f"RAM    : {mem['used_pct']:5.1f}% {status_dot(mem['used_pct'])}  ({mem['used_gib']:.1f}/{mem['total_gib']:.1f}G)",
        f"Swap   : {mem['swap_pct']:5.1f}% {status_dot(mem['swap_pct'])}  ({mem['swap_used_gib']:.1f}/{mem['swap_total_gib']:.1f}G)",
    ]
    for d in disks:
        lbl = "Disk / " if d["mount"] == "/" else ("Home   " if d["mount"] == "/home" else trunc(d["mount"], 7).ljust(7))
        box.append(
            f"{lbl}: {d['used_pct']:5.1f}% {status_dot(d['used_pct'])}  ({int(round(d['used_gb']))}/{int(round(d['total_gb']))}G)"
        )

    sec_box = [
        f"Docker    : {docker_running}/{docker_total} up {d_dot} (reclaim {reclaim_img})",
        f"Backup DB : {backup_report['db']['size']} | Cfg: {backup_report['cfg']['size']} {b_dot}",
        f"SSH Gagal : {ssh_stats['failed']}x ({ssh_stats['unique_fail_ips']} IP) | OK: {ssh_stats['accepted']}x",
        f"Heartbeat : {'Aktif 🟢' if hc_enabled else 'Belum diset 🟡'}",
    ]
    lines = [
        f"📋 <b>{sim_tag}RINGKASAN MINGGUAN SERVER</b>",
        f"🖥️ <code>{html.escape(hostname)}</code> · {html.escape(now_short_str())}",
        "",
        "<pre>" + html.escape("\n".join(box)) + "</pre>",
        "",
        "🛡️ <b>Service, Backup &amp; Keamanan</b>",
        "<pre>" + html.escape("\n".join(sec_box)) + "</pre>",
    ]
    if docker_issues or not backup_report["ok"]:
        lines.append("")
        lines.append("⚠️ <b>Perlu Perhatian</b>")
        for item in docker_issues[:3]:
            lines.append(f"• Docker: <code>{html.escape(item)}</code>")
        for item in backup_report["issues"][:3]:
            lines.append(f"• {html.escape(item)}")
    else:
        lines.extend(["", "✅ Semua sistem sehat &amp; monitoring aktif."])
    return "\n".join(lines)


# ==============================================================================
# Simulations for Individual Scenario Testing
# ==============================================================================


def build_simulation(scenario: str, cfg: dict[str, Any]) -> str:
    hostname = cfg["hostname"]
    mem = measure_memory()
    disks = measure_disks(["/", "/home"])
    loadavg = get_load_average()

    if scenario == "cpu":
        top_cpu = get_top_processes("cpu", 5)
        docker_stats = get_docker_stats()
        return format_resource_alert(
            hostname=hostname,
            cpu_pct=94.2,
            mem=mem,
            disks=disks,
            loadavg=(max(loadavg[0], 7.4), loadavg[1], loadavg[2]),
            cpu_triggered=True,
            ram_triggered=False,
            swap_triggered=False,
            disk_alerts=[],
            top_cpu_procs=top_cpu,
            top_mem_procs=[],
            docker_stats=docker_stats,
            simulated=True,
        )

    if scenario == "ram":
        top_mem = get_top_processes("mem", 5)
        docker_stats = get_docker_stats()
        sim_mem = dict(mem)
        sim_mem["used_pct"] = 92.4
        sim_mem["used_gib"] = round(sim_mem["total_gib"] * 0.924, 1)
        sim_mem["avail_gib"] = round(max(0.4, sim_mem["total_gib"] - sim_mem["used_gib"]), 1)
        return format_resource_alert(
            hostname=hostname,
            cpu_pct=21.5,
            mem=sim_mem,
            disks=disks,
            loadavg=loadavg,
            cpu_triggered=False,
            ram_triggered=True,
            swap_triggered=False,
            disk_alerts=[],
            top_cpu_procs=[],
            top_mem_procs=top_mem,
            docker_stats=docker_stats,
            simulated=True,
        )

    if scenario == "disk":
        sim_disks = [dict(d) for d in disks]
        if sim_disks:
            sim_disks[0]["used_pct"] = 92.8
            sim_disks[0]["used_gb"] = round(sim_disks[0]["total_gb"] * 0.928, 1)
            sim_disks[0]["free_gb"] = round(sim_disks[0]["total_gb"] - sim_disks[0]["used_gb"], 1)
        disk_alerts = [sim_disks[0]] if sim_disks else []
        culprits = {sim_disks[0]["mount"]: get_top_disk_consumers(sim_disks[0]["mount"], 5)} if sim_disks else {}
        return format_resource_alert(
            hostname=hostname,
            cpu_pct=16.0,
            mem=mem,
            disks=sim_disks,
            loadavg=loadavg,
            cpu_triggered=False,
            ram_triggered=False,
            swap_triggered=False,
            disk_alerts=disk_alerts,
            top_cpu_procs=[],
            top_mem_procs=[],
            docker_stats=[],
            disk_culprits=culprits,
            docker_disk_summary=get_docker_disk_summary(),
            simulated=True,
        )

    if scenario == "docker":
        return format_docker_problem_alert(
            hostname=hostname,
            problems=[{"name": "immich-server", "status": "Up 3 days (unhealthy)"}],
            simulated=True,
        )

    if scenario == "bruteforce":
        return format_bruteforce_alert(
            hostname=hostname,
            ip="203.0.113.45",
            count=8,
            span_sec=34,
            max_fails=cfg["bruteforce_max_fails"],
            window_sec=cfg["bruteforce_window_sec"],
            users=["root", "admin", "ubuntu"],
            simulated=True,
        )

    if scenario == "compromise":
        return format_compromise_alert(
            hostname=hostname,
            severity_title="🆘 CRITICAL: BRUTE-FORCE BERHASIL LOGIN!",
            user="sysadmin",
            method="password",
            ip="203.0.113.45",
            port="48291",
            login_time_str=datetime.now().astimezone().strftime("%H:%M:%S %Z"),
            fail_summary="8x (puncak 8x/60d)",
            detail_note="IP ini melakukan brute-force lalu tiba-tiba berhasil login ke server!",
            simulated=True,
        )

    if scenario == "recovered":
        return format_recovery_alert(
            hostname=hostname,
            recovered_items=["CPU (22.4%)", "RAM (51.2%)"],
            cpu_pct=22.4,
            mem=mem,
            disks=disks,
            simulated=True,
        )

    if scenario == "reboot":
        boot_str, up_str = get_system_boot_info()
        d_run, d_tot, d_iss = get_docker_container_counts()
        return format_boot_alert(
            hostname=hostname,
            boot_str=boot_str,
            uptime_str=up_str,
            cpu_pct=measure_cpu_percent(0.5),
            mem=mem,
            disks=disks,
            loadavg=loadavg,
            docker_running=d_run,
            docker_total=d_tot,
            docker_issues=d_iss,
            simulated=True,
        )

    if scenario == "foreign_ssh":
        return format_foreign_ssh_login_alert(
            hostname=hostname,
            user="sysadmin",
            method="publickey",
            ip="198.51.100.50",
            port="51244",
            login_time_str=datetime.now().astimezone().strftime("%H:%M:%S %Z"),
            simulated=True,
        )

    if scenario == "backup_fail":
        fake_report = {
            "ok": False,
            "db": {"ok": False, "latest": "2026-12-16_030001", "size": "118.0M", "age_h": 38.2, "errors": 1},
            "cfg": {"ok": True, "latest": "mances-backup-2026-12-17_033001.tar.gz", "size": "15.0M", "age_h": 1.0},
            "issues": [
                "Backup DB usang (38.2 jam lalu: 2026-12-16_030001)",
                "Backup DB mencatat 1 error di log terakhir",
            ],
        }
        return format_backup_alert(hostname=hostname, report=fake_report, simulated=True)

    if scenario == "weekly":
        _, up_str = get_system_boot_info()
        d_run, d_tot, d_iss = get_docker_container_counts()
        return format_weekly_digest(
            hostname=hostname,
            uptime_str=up_str,
            cpu_pct=measure_cpu_percent(0.5),
            mem=mem,
            disks=disks,
            loadavg=loadavg,
            docker_running=d_run,
            docker_total=d_tot,
            docker_issues=d_iss,
            docker_disk=get_docker_disk_summary(),
            backup_report=inspect_backups(cfg),
            ssh_stats=collect_ssh_log_stats(cfg["auth_log_path"]),
            hc_enabled=bool(cfg["healthchecks_url"]),
            simulated=True,
        )

    raise ValueError(f"Unknown simulation scenario: {scenario}")


# ==============================================================================
# CLI Entrypoint
# ==============================================================================


def main() -> int:
    parser = argparse.ArgumentParser(description="Server Guardian Monitor (mances-pc)")
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV_PATH, help="Path to .env file")
    parser.add_argument("--dry-run", action="store_true", help="Do not send Telegram or mutate state")
    parser.add_argument("--status", action="store_true", help="Print current live metrics and exit")
    parser.add_argument(
        "--test-telegram",
        action="store_true",
        help="Send a clean live status message to Telegram",
    )
    parser.add_argument(
        "--boot-notify",
        action="store_true",
        help="Send a server reboot/boot notification (with retry for network readiness)",
    )
    parser.add_argument(
        "--delay",
        type=int,
        default=0,
        help="Optional startup delay in seconds before --boot-notify",
    )
    parser.add_argument(
        "--check-backups",
        action="store_true",
        help="Verify daily DB & config backups (alerts Telegram only on failure unless --always-notify)",
    )
    parser.add_argument(
        "--always-notify",
        action="store_true",
        help="With --check-backups, send Telegram message even when all backups are healthy",
    )
    parser.add_argument(
        "--weekly-digest",
        action="store_true",
        help="Send weekly server health, backup, and security summary to Telegram",
    )
    parser.add_argument(
        "--simulate",
        choices=[
            "cpu",
            "ram",
            "disk",
            "docker",
            "bruteforce",
            "compromise",
            "foreign_ssh",
            "backup_fail",
            "weekly",
            "recovered",
            "reboot",
            "all",
        ],
        help="Preview or send simulated alert(s) (add --send to push to Telegram)",
    )
    parser.add_argument("--send", action="store_true", help="Actually send simulated alert to Telegram")
    args = parser.parse_args()

    load_env_file(args.env)
    cfg = get_config()

    if args.status:
        cpu_pct = measure_cpu_percent(1.0)
        mem = measure_memory()
        disks = measure_disks(["/", "/home"])
        loadavg = get_load_average()
        print(f"Host       : {cfg['hostname']}")
        print(f"Time       : {now_short_str()}")
        print(f"CPU        : {cpu_pct}% (threshold {cfg['cpu_threshold']}%) | Load: {loadavg}")
        print(
            f"RAM        : {mem['used_pct']}% ({mem['used_gib']}/{mem['total_gib']} GiB, "
            f"avail {mem['avail_gib']} GiB, threshold {cfg['ram_threshold']}%)"
        )
        print(f"Swap       : {mem['swap_pct']}% ({mem['swap_used_gib']}/{mem['swap_total_gib']} GiB)")
        for d in disks:
            print(f"Disk {d['mount']:<5} : {d['used_pct']}% ({d['used_gb']}/{d['total_gb']} GB)")
        print(f"Auth Log   : {cfg['auth_log_path']} (exists={cfg['auth_log_path'].is_file()})")
        print(
            f"Telegram   : chat_id={cfg['chat_id']} | token_configured={'YES' if cfg['bot_token'] else 'NO'}"
        )
        print(f"Healthcheck: configured={'YES' if cfg['healthchecks_url'] else 'NO'}")
        print(f"Foreign SSH: alert={'ON' if cfg['alert_foreign_ssh'] else 'OFF'} | trusted={cfg['trusted_ssh_cidrs']}")
        return 0

    if args.test_telegram:
        cpu_pct = measure_cpu_percent(1.0)
        mem = measure_memory()
        disks = measure_disks(["/", "/home"])
        loadavg = get_load_average()
        msg = "\n".join(
            [
                "✅ <b>SERVER GUARDIAN AKTIF</b>",
                f"🖥️ <code>{html.escape(cfg['hostname'])}</code> · {html.escape(now_short_str())}",
                "",
                _build_metrics_box(cpu_pct, mem, disks, loadavg),
                "",
                "<b>Alert Aktif (Independen / OR)</b>",
                f"• CPU / RAM / Swap / Disk ≥ <b>{int(cfg['cpu_threshold'])}%</b>",
                "• Docker unhealthy / restarting",
                f"• SSH brute-force (&gt;{cfg['bruteforce_max_fails']}x / {cfg['bruteforce_window_sec']} dtk)",
                "• Login SSH berhasil pasca gagal",
            ]
        )
        ok = send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=args.dry_run)
        return 0 if ok else 1

    if args.boot_notify:
        if args.delay > 0:
            time.sleep(args.delay)
        boot_str, up_str = get_system_boot_info()
        cpu_pct = measure_cpu_percent(1.0)
        mem = measure_memory()
        disks = measure_disks(["/", "/home"])
        loadavg = get_load_average()
        d_run, d_tot, d_iss = get_docker_container_counts()
        msg = format_boot_alert(
            hostname=cfg["hostname"],
            boot_str=boot_str,
            uptime_str=up_str,
            cpu_pct=cpu_pct,
            mem=mem,
            disks=disks,
            loadavg=loadavg,
            docker_running=d_run,
            docker_total=d_tot,
            docker_issues=d_iss,
        )
        # Retry up to 4 times (20s apart) in case Wi-Fi/router/network finishes coming up after power outage
        for attempt in range(4):
            if send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=args.dry_run):
                return 0
            if attempt < 3:
                time.sleep(20)
        return 1

    if args.check_backups:
        report = inspect_backups(cfg)
        if not report["ok"] or args.always_notify:
            msg = format_backup_alert(cfg["hostname"], report)
            ok = send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=args.dry_run)
            return 0 if ok else 1
        return 0

    if args.weekly_digest:
        _, up_str = get_system_boot_info()
        cpu_pct = measure_cpu_percent(1.0)
        mem = measure_memory()
        disks = measure_disks(["/", "/home"])
        loadavg = get_load_average()
        d_run, d_tot, d_iss = get_docker_container_counts()
        msg = format_weekly_digest(
            hostname=cfg["hostname"],
            uptime_str=up_str,
            cpu_pct=cpu_pct,
            mem=mem,
            disks=disks,
            loadavg=loadavg,
            docker_running=d_run,
            docker_total=d_tot,
            docker_issues=d_iss,
            docker_disk=get_docker_disk_summary(),
            backup_report=inspect_backups(cfg),
            ssh_stats=collect_ssh_log_stats(cfg["auth_log_path"]),
            hc_enabled=bool(cfg["healthchecks_url"]),
        )
        ok = send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=args.dry_run)
        return 0 if ok else 1

    if args.simulate:
        scenarios = (
            ["cpu", "ram", "disk", "docker", "bruteforce", "compromise", "recovered"]
            if args.simulate == "all"
            else [args.simulate]
        )
        all_ok = True
        for idx, sc in enumerate(scenarios):
            msg = build_simulation(sc, cfg)
            ok = send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=not args.send)
            all_ok = all_ok and ok
            if args.send and idx < len(scenarios) - 1:
                time.sleep(1.5)
        return 0 if all_ok else 1

    state = load_state(cfg["state_path"])
    check_resources(cfg, state, dry_run=args.dry_run)
    check_ssh_auth(cfg, state, dry_run=args.dry_run)
    if not args.dry_run:
        save_state(cfg["state_path"], state)
    ping_healthchecks(cfg["healthchecks_url"], dry_run=args.dry_run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
