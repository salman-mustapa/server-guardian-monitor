#!/usr/bin/env python3
"""
Guardian SOC Core Engine:
- SQLite Incident & Storyline Store (WAL mode, zero lock contention)
- Live DFIR Pipeline: SIGSTOP (Freeze in RAM) -> Capture Volatile Forensics -> SIGKILL / Single-Container Pause
- Local Threat Intelligence Feed Cache (Abuse.ch Feodo Tracker, Spamhaus DROP, URLhaus/ThreatFox)
- Cached GeoIP / ISP / ASN Attacker Attribution
- Strict Host-Safety Guardrails: NEVER locks down host networking, Tailscale, SSH, DNS, or internet!

Pure Python 3 stdlib (zero external dependencies, minimal RAM footprint).
"""

from __future__ import annotations

import base64
import hashlib
import html
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "soc_incidents.db"
INCIDENTS_DIR = BASE_DIR / "incidents"
QUARANTINE_DIR = BASE_DIR / "quarantine"

# Containers that MUST NEVER be auto-paused or network-disconnected blindly
# (prevents accidental lockout of core management/DB/proxy infrastructure)
DEFAULT_PROTECTED_CONTAINERS = {
    "big-bear-portainer",
    "big-bear-dozzle",
    "postgresql",
    "mariadb",
    "redis-main",
    "immich-postgres",
    "big-bear-umami-db-1",
}

MITRE_CATALOG: dict[str, tuple[str, str]] = {
    "REVERSE SHELL / RCE": ("T1059", "Command and Scripting Interpreter"),
    "DOWNLOAD-EXEC STAGER / DROPPER": ("T1105", "Ingress Tool Transfer"),
    "DNS EXFILTRATION / C2 CALLBACK": ("T1071.004", "Application Layer Protocol: DNS"),
    "CRYPTO-MINER": ("T1496", "Resource Hijacking"),
    "BINARY ILEGAL (/tmp / /dev/shm / memfd)": ("T1059.004", "Unix Shell / Fileless Execution"),
    "WEB RCE (SHELL SPAWN)": ("T1190", "Exploit Public-Facing Application"),
    "WEBSHELL / BACKDOOR": ("T1505.003", "Server Software Component: Web Shell"),
    "C2 OUTBOUND / PORT ASING": ("T1071", "Application Layer Protocol / C2"),
    "WEB ATTACK (SQLi / RCE)": ("T1190", "Exploit Public-Facing Application"),
    "DOCKER ROGUE": ("T1610", "Deploy Container"),
    "DOCKER LIFECYCLE": ("T1610", "Container Lifecycle Event"),
    "PRIVILEGE ESCALATION": ("T1548", "Abuse Elevation Control Mechanism"),
    "PERSISTENCE / FIM": ("T1543", "Create or Modify System Process / Persistence"),
    "RANSOMWARE CANARY / MASS-ENCRYPT": ("T1486", "Data Encrypted for Impact"),
    "LATERAL MOVEMENT / INTERNAL SCAN": ("T1021", "Remote Services / Internal Pivoting"),
    "CONTAINER ESCAPE / SECRET HARVEST": ("T1611", "Escape to Host / Credential Dumping"),
    "KERNEL AUDITD HIT-AND-RUN": ("T1059", "Rapid Short-Lived Execution (auditd)"),
    "ANTI-TAMPER / SELF-DEFENSE": ("T1562.001", "Impair Defenses: Disable or Modify Tools"),
}

SECRET_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"(?i)((?:--?(?:pass(?:word)?|token|secret|api[-_]?key)|(?:PASS(?:WORD)?|TOKEN|SECRET|API_KEY|AUTH)=)[\s=]*)([^\s'\"&;]+)"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)(Bearer\s+)([A-Za-z0-9._~+/=-]{8,})"), r"\1[REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_PAT]"),
    (re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{16,}\b"), "[REDACTED_DOCKER_PAT]"),
    (re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b"), "[REDACTED_TG_TOKEN]"),
]


def redact_secrets(text: str) -> str:
    if not text:
        return "-"
    out = text
    for pat, repl in SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def now_iso() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def run_cmd_safe(cmd: list[str], timeout: int = 6) -> str:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return (res.stdout or "").strip()
    except Exception:
        return ""


def sha256_file(path: Path, max_bytes: int = 32 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    read_total = 0
    with open(path, "rb") as fh:
        while read_total < max_bytes:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            read_total += len(chunk)
    return h.hexdigest()


def is_public_ip(ip_str: str) -> bool:
    if not ip_str or ip_str in ("-", "localhost"):
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj in ipaddress.ip_network("100.64.0.0/10")  # Tailscale CGNAT
        )
    except ValueError:
        return False


def get_soc_web_urls() -> tuple[str, str]:
    port = os.environ.get("SOC_WEB_PORT", "8099").strip() or "8099"
    lan_ip = os.environ.get("SOC_LAN_IP", "").strip()
    ts_ip = os.environ.get("SOC_TAILSCALE_IP", "").strip()
    if not lan_ip:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(0.5)
            s.connect(("8.8.8.8", 80))
            lan_ip = s.getsockname()[0]
            s.close()
        except Exception:
            lan_ip = "127.0.0.1"
    if not ts_ip:
        out = run_cmd_safe(["ip", "-4", "-o", "addr", "show", "tailscale0"], timeout=2)
        m = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            ts_ip = m.group(1)
    lan_url = f"http://{lan_ip}:{port}"
    ts_url = f"http://{ts_ip}:{port}" if ts_ip else ""
    return lan_url, ts_url


# ==============================================================================
# SQLite Storage Layer
# ==============================================================================


class SocStore:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    case_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    mitre_id TEXT NOT NULL DEFAULT '',
                    mitre_name TEXT NOT NULL DEFAULT '',
                    title TEXT NOT NULL,
                    source_ip TEXT NOT NULL DEFAULT '',
                    dest_ip TEXT NOT NULL DEFAULT '',
                    source_geo_json TEXT NOT NULL DEFAULT '{}',
                    threat_intel_json TEXT NOT NULL DEFAULT '{}',
                    container_name TEXT NOT NULL DEFAULT '',
                    container_ip TEXT NOT NULL DEFAULT '',
                    pid TEXT NOT NULL DEFAULT '',
                    user_name TEXT NOT NULL DEFAULT '',
                    cmdline TEXT NOT NULL DEFAULT '',
                    mitigation_status TEXT NOT NULL DEFAULT '',
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    resolved INTEGER NOT NULL DEFAULT 0,
                    bundle_path TEXT NOT NULL DEFAULT '',
                    storyline_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(created_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_incidents_sev ON incidents(severity);
                CREATE INDEX IF NOT EXISTS idx_incidents_cat ON incidents(category);

                CREATE TABLE IF NOT EXISTS threat_intel_iocs (
                    indicator TEXT PRIMARY KEY,
                    ioc_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    malware TEXT NOT NULL DEFAULT '',
                    confidence TEXT NOT NULL DEFAULT 'high',
                    updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_iocs_type ON threat_intel_iocs(ioc_type);

                CREATE TABLE IF NOT EXISTS geoip_cache (
                    ip TEXT PRIMARY KEY,
                    country TEXT NOT NULL DEFAULT '',
                    country_code TEXT NOT NULL DEFAULT '',
                    city TEXT NOT NULL DEFAULT '',
                    isp TEXT NOT NULL DEFAULT '',
                    asn TEXT NOT NULL DEFAULT '',
                    rdns TEXT NOT NULL DEFAULT '',
                    updated_ts REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    created_ts REAL NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT ''
                );
                """
            )
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def save_incident(self, rec: dict[str, Any]) -> str:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    case_id, created_at, created_ts, severity, category, mitre_id, mitre_name,
                    title, source_ip, dest_ip, source_geo_json, threat_intel_json,
                    container_name, container_ip, pid, user_name, cmdline,
                    mitigation_status, is_simulated, resolved, bundle_path, storyline_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["case_id"],
                    rec["created_at"],
                    float(rec["created_ts"]),
                    rec["severity"],
                    rec["category"],
                    rec.get("mitre_id", ""),
                    rec.get("mitre_name", ""),
                    rec["title"],
                    rec.get("source_ip", ""),
                    rec.get("dest_ip", ""),
                    json.dumps(rec.get("source_geo", {}), ensure_ascii=False),
                    json.dumps(rec.get("threat_intel", {}), ensure_ascii=False),
                    rec.get("container_name", ""),
                    rec.get("container_ip", ""),
                    str(rec.get("pid", "")),
                    rec.get("user_name", ""),
                    rec.get("cmdline", ""),
                    rec.get("mitigation_status", ""),
                    1 if rec.get("is_simulated") else 0,
                    1 if rec.get("resolved") else 0,
                    rec.get("bundle_path", ""),
                    json.dumps(rec.get("storyline", {}), ensure_ascii=False),
                ),
            )
        return rec["case_id"]

    def list_incidents(
        self,
        limit: int = 80,
        severity: str = "",
        category: str = "",
        query: str = "",
        include_simulated: bool = True,
    ) -> list[dict[str, Any]]:
        where: list[str] = []
        params: list[Any] = []
        if severity:
            where.append("UPPER(severity) = ?")
            params.append(severity.upper())
        if category:
            where.append("category LIKE ?")
            params.append(f"%{category}%")
        if not include_simulated:
            where.append("is_simulated = 0")
        if query:
            like = f"%{query}%"
            where.append(
                "(case_id LIKE ? OR title LIKE ? OR source_ip LIKE ? OR dest_ip LIKE ? "
                "OR container_name LIKE ? OR cmdline LIKE ? OR mitre_id LIKE ?)"
            )
            params.extend([like] * 7)
        sql = "SELECT * FROM incidents"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY created_ts DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_incident(self, case_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM incidents WHERE case_id = ?", (case_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def set_resolved(self, case_id: str, resolved: bool) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE incidents SET resolved = ? WHERE case_id = ?",
                (1 if resolved else 0, case_id),
            )
            return cur.rowcount > 0

    def delete_simulated_incidents(self) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM incidents WHERE is_simulated = 1")
            return cur.rowcount

    def get_stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM incidents WHERE is_simulated = 0").fetchone()[0]
            sim_total = conn.execute("SELECT COUNT(*) FROM incidents WHERE is_simulated = 1").fetchone()[0]
            critical = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE is_simulated = 0 AND UPPER(severity)='CRITICAL'"
            ).fetchone()[0]
            high = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE is_simulated = 0 AND UPPER(severity)='HIGH'"
            ).fetchone()[0]
            mitigated = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE is_simulated = 0 AND ("
                "mitigation_status LIKE '%AUTO-KILL%' OR mitigation_status LIKE '%PAUSED%' OR mitigation_status LIKE '%KARANTINA%')"
            ).fetchone()[0]
            unresolved = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE is_simulated = 0 AND resolved = 0"
            ).fetchone()[0]
            iocs = conn.execute("SELECT COUNT(*) FROM threat_intel_iocs").fetchone()[0]
            ioc_last = conn.execute("SELECT MAX(updated_at) FROM threat_intel_iocs").fetchone()[0] or 0
            ioc_by_type = {
                r["ioc_type"]: r["c"]
                for r in conn.execute("SELECT ioc_type, COUNT(*) as c FROM threat_intel_iocs GROUP BY ioc_type").fetchall()
            }
            ioc_by_source = [
                {"source": r["source"], "ioc_type": r["ioc_type"], "count": r["c"]}
                for r in conn.execute(
                    "SELECT source, ioc_type, COUNT(*) as c FROM threat_intel_iocs GROUP BY source, ioc_type ORDER BY c DESC"
                ).fetchall()
            ]
            by_cat_rows = conn.execute(
                "SELECT category, COUNT(*) as c FROM incidents WHERE is_simulated = 0 GROUP BY category ORDER BY c DESC LIMIT 8"
            ).fetchall()
        return {
            "total_real": total,
            "total_simulated": sim_total,
            "critical": critical,
            "high": high,
            "auto_mitigated": mitigated,
            "unresolved": unresolved,
            "threat_intel_iocs": iocs,
            "threat_intel_by_type": ioc_by_type,
            "threat_intel_by_source": ioc_by_source,
            "threat_intel_updated": datetime.fromtimestamp(ioc_last).strftime("%Y-%m-%d %H:%M") if ioc_last else "Belum sync",
            "by_category": [{"category": r["category"], "count": r["c"]} for r in by_cat_rows],
        }

    def log_audit(self, actor: str, action: str, target: str, detail: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (created_at, created_ts, actor, action, target, detail) VALUES (?, ?, ?, ?, ?, ?)",
                (now_iso(), time.time(), actor, action, target, detail[:400]),
            )

    def list_audit_events(self, limit: int = 40) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY created_ts DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def lookup_ioc(self, indicator: str) -> dict[str, Any]:
        if not indicator or indicator in ("-", "0.0.0.0"):
            return {"matched": False}
        clean = indicator.strip().lower()
        # Normalize full URL input (e.g. https://evil.com/path -> evil.com)
        if "://" in clean:
            parsed = urllib.parse.urlparse(clean)
            if parsed.hostname:
                clean = parsed.hostname.lower()
        clean = clean.rstrip(".")
        with self._connect() as conn:
            row = conn.execute(
                "SELECT indicator, ioc_type, source, malware, confidence, updated_at FROM threat_intel_iocs WHERE indicator = ?",
                (clean,),
            ).fetchone()
            if row:
                return {"matched": True, **dict(row)}
            # Check parent domains for subdomain queries (e.g. a.b.evil.com -> evil.com)
            if "." in clean and not clean.replace(".", "").isdigit():
                parts = clean.split(".")
                for i in range(1, len(parts) - 1):
                    parent = ".".join(parts[i:])
                    prow = conn.execute(
                        "SELECT indicator, ioc_type, source, malware, confidence, updated_at FROM threat_intel_iocs WHERE indicator = ? AND ioc_type = 'domain'",
                        (parent,),
                    ).fetchone()
                    if prow:
                        return {"matched": True, **dict(prow)}
            # Check CIDR match for IPv4 Spamhaus DROP ranges
            try:
                ip_obj = ipaddress.ip_address(clean)
                if ip_obj.version == 4:
                    cidrs = conn.execute(
                        "SELECT indicator, ioc_type, source, malware, confidence, updated_at FROM threat_intel_iocs WHERE ioc_type = 'cidr'"
                    ).fetchall()
                    for c in cidrs:
                        try:
                            if ip_obj in ipaddress.ip_network(c["indicator"], strict=False):
                                return {"matched": True, **dict(c)}
                        except ValueError:
                            continue
            except ValueError:
                pass
        return {"matched": False}

    def upsert_iocs(self, rows: list[tuple[str, str, str, str, str, float]]) -> int:
        if not rows:
            return 0
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO threat_intel_iocs
                (indicator, ioc_type, source, malware, confidence, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def get_geoip(self, ip: str, allow_network: bool = True) -> dict[str, Any]:
        if not ip or ip in ("-", "0.0.0.0"):
            return {}
        clean = ip.strip("[]")
        if not is_public_ip(clean):
            scope = "Tailscale Mesh" if clean.startswith("100.") else ("LAN / Docker Internal" if clean.startswith(("10.", "172.", "192.168.")) else "Localhost")
            return {"ip": clean, "country": scope, "country_code": "LOCAL", "city": "-", "isp": scope, "asn": "-", "rdns": ""}

        now_ts = time.time()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM geoip_cache WHERE ip = ?", (clean,)).fetchone()
            if row and (now_ts - float(row["updated_ts"])) < 7 * 86400:
                return dict(row)

        rdns = ""
        old_t = socket.getdefaulttimeout()
        try:
            socket.setdefaulttimeout(1.2)
            h, _, _ = socket.gethostbyaddr(clean)
            if h and h != clean:
                rdns = h
        except Exception:
            pass
        finally:
            socket.setdefaulttimeout(old_t)

        geo: dict[str, Any] = {
            "ip": clean,
            "country": "Unknown",
            "country_code": "??",
            "city": "-",
            "isp": "-",
            "asn": "-",
            "rdns": rdns,
            "updated_ts": now_ts,
        }
        if allow_network:
            ctx = ssl.create_default_context()
            try:
                req = urllib.request.Request(
                    f"https://ipwho.is/{urllib.parse.quote(clean)}",
                    headers={"User-Agent": "mances-pc-guardian-soc/1.0"},
                )
                with urllib.request.urlopen(req, timeout=2.5, context=ctx) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if data.get("success"):
                        conn_info = data.get("connection") or {}
                        geo["country"] = str(data.get("country") or "Unknown")
                        geo["country_code"] = str(data.get("country_code") or "??")
                        geo["city"] = str(data.get("city") or "-")
                        geo["isp"] = str(conn_info.get("isp") or conn_info.get("org") or "-")
                        asn_num = conn_info.get("asn")
                        geo["asn"] = f"AS{asn_num}" if asn_num else "-"
            except Exception:
                # Fallback lightweight hint for GitHub/MSFT ranges
                if clean.startswith("20.205.243.") or clean.startswith("140.82."):
                    geo["country"] = "United States"
                    geo["country_code"] = "US"
                    geo["isp"] = "Microsoft / GitHub"

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO geoip_cache
                (ip, country, country_code, city, isp, asn, rdns, updated_ts)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    geo["ip"],
                    geo["country"],
                    geo["country_code"],
                    geo["city"],
                    geo["isp"],
                    geo["asn"],
                    geo["rdns"],
                    geo["updated_ts"],
                ),
            )
        return geo

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        for jkey, outkey in (
            ("source_geo_json", "source_geo"),
            ("threat_intel_json", "threat_intel"),
            ("storyline_json", "storyline"),
        ):
            try:
                d[outkey] = json.loads(d.pop(jkey) or "{}")
            except Exception:
                d[outkey] = {}
        d["is_simulated"] = bool(d.get("is_simulated"))
        d["resolved"] = bool(d.get("resolved"))
        return d


# ==============================================================================
# Local Threat Intelligence Feed Sync (Free, Public, Zero-API-Key)
# ==============================================================================


def refresh_threat_intel_feeds(store: SocStore) -> dict[str, Any]:
    """Download lightweight high-confidence public Threat Intel feeds (IPs, CIDRs, Domains) into local SQLite."""
    ctx = ssl.create_default_context()
    now_ts = time.time()
    summary: dict[str, Any] = {"ok": True, "added": 0, "sources": {}}
    rows: list[tuple[str, str, str, str, str, float]] = []

    feeds = [
        (
            "feodo_c2",
            "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
            "ip",
            "Botnet C2 (Abuse.ch Feodo)",
            5000,
        ),
        (
            "spamhaus_drop",
            "https://www.spamhaus.org/drop/drop.txt",
            "cidr",
            "Hijacked/Botnet Range (Spamhaus DROP)",
            5000,
        ),
        (
            "et_compromised",
            "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            "ip",
            "Compromised / Attacker IP (Emerging Threats)",
            5000,
        ),
        (
            "cinsscore_badguys",
            "https://cinsscore.com/list/ci-badguys.txt",
            "ip",
            "Active Scanner / Brute-Force IP (CINS Army)",
            15000,
        ),
        (
            "urlhaus_domains",
            "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt",
            "domain",
            "Malware Distribution Domain (URLhaus)",
            10000,
        ),
        (
            "phishing_army",
            "https://phishing.army/download/phishing_army_blocklist.txt",
            "domain",
            "Phishing / Credential Trap Domain (Phishing Army)",
            10000,
        ),
    ]

    for name, url, kind, default_malware, cap in feeds:
        count = 0
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "mances-pc-guardian-soc/1.0"})
            with urllib.request.urlopen(req, timeout=14, context=ctx) as resp:
                text = resp.read(3 * 1024 * 1024).decode("utf-8", errors="replace")
            for raw in text.splitlines():
                if count >= cap:
                    break
                line = raw.strip()
                if not line or line.startswith(("#", ";", "!")):
                    continue
                if kind == "ip":
                    ip = line.split()[0]
                    try:
                        ipaddress.ip_address(ip)
                        rows.append((ip, "ip", name, default_malware, "high", now_ts))
                        count += 1
                    except ValueError:
                        continue
                elif kind == "cidr":
                    cidr = line.split(";")[0].strip()
                    try:
                        ipaddress.ip_network(cidr, strict=False)
                        rows.append((cidr, "cidr", name, default_malware, "high", now_ts))
                        count += 1
                    except ValueError:
                        continue
                elif kind == "domain":
                    dom = line.split()[0].lower().rstrip(".")
                    if "://" in dom:
                        dom = (urllib.parse.urlparse(dom).hostname or "").lower()
                    if not dom or "." not in dom or len(dom) > 190:
                        continue
                    try:
                        ipaddress.ip_address(dom)
                        itype = "ip"
                    except ValueError:
                        itype = "domain"
                    rows.append((dom, itype, name, default_malware, "high", now_ts))
                    count += 1
            summary["sources"][name] = {"status": "ok", "count": count}
        except Exception as exc:
            summary["sources"][name] = {"status": f"error:{type(exc).__name__}", "count": 0}

    if rows:
        seen: dict[str, tuple[str, str, str, str, str, float]] = {}
        for r in rows:
            if r[0] not in seen:
                seen[r[0]] = r
        summary["added"] = store.upsert_iocs(list(seen.values()))
    return summary


# ==============================================================================
# Live DFIR Capture: SIGSTOP -> Capture Volatile RAM Forensics -> SIGKILL
# ==============================================================================


def _read_proc_cmdline(pid: str) -> str:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
        cmd = " ".join(p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p).strip()
        return redact_secrets(cmd) if cmd else "-"
    except OSError:
        return "-"


def _read_proc_basic(pid: str) -> dict[str, str]:
    pdir = Path(f"/proc/{pid}")
    info = {"pid": pid, "ppid": "0", "user": "-", "comm": "-", "cmdline": "-", "exe": "-", "cwd": "-", "rss_kb": "0"}
    try:
        info["comm"] = (pdir / "comm").read_text(encoding="utf-8", errors="replace").strip() or "-"
    except OSError:
        pass
    info["cmdline"] = _read_proc_cmdline(pid)
    try:
        info["exe"] = os.readlink(pdir / "exe")
    except OSError:
        pass
    try:
        info["cwd"] = os.readlink(pdir / "cwd")
    except OSError:
        pass
    try:
        st = (pdir / "status").read_text(encoding="utf-8", errors="replace")
        m_p = re.search(r"^PPid:\s*(\d+)", st, re.MULTILINE)
        if m_p:
            info["ppid"] = m_p.group(1)
        m_u = re.search(r"^Uid:\s*(\d+)", st, re.MULTILINE)
        if m_u:
            uid_i = int(m_u.group(1))
            try:
                info["user"] = pwd.getpwuid(uid_i).pw_name
            except KeyError:
                info["user"] = f"uid:{uid_i}"
        m_r = re.search(r"^VmRSS:\s*(\d+)", st, re.MULTILINE)
        if m_r:
            info["rss_kb"] = m_r.group(1)
    except OSError:
        pass
    return info


def build_process_tree(pid_str: str) -> dict[str, Any]:
    """Build full ancestry chain (root -> ... -> target) + immediate children for Storyline."""
    ancestry: list[dict[str, str]] = []
    cur = pid_str
    visited: set[str] = set()
    for _ in range(10):
        if not cur or not cur.isdigit() or cur == "0" or cur in visited:
            break
        visited.add(cur)
        node = _read_proc_basic(cur)
        ancestry.append(node)
        if cur == "1":
            break
        cur = node["ppid"]
    ancestry.reverse()

    children: list[dict[str, str]] = []
    out = run_cmd_safe(["ps", "-eo", "pid,ppid,comm"], timeout=4)
    for line in out.splitlines()[1:]:
        parts = line.strip().split(None, 2)
        if len(parts) == 3 and parts[1] == pid_str:
            children.append(_read_proc_basic(parts[0]))
            if len(children) >= 8:
                break
    return {"ancestry": ancestry, "children": children}


def capture_volatile_proc_artifacts(pid_str: str, bundle_dir: Path) -> dict[str, Any]:
    """Capture /proc/<pid> volatile RAM artifacts while process is frozen via SIGSTOP."""
    artifacts: dict[str, Any] = {
        "pid": pid_str,
        "exe": "-",
        "exe_deleted_or_memfd": False,
        "exe_sha256": "-",
        "ram_binary_saved": "",
        "cwd": "-",
        "open_fds": [],
        "suspicious_maps": [],
        "sockets": [],
        "env_keys": [],
        "process_tree": {"ancestry": [], "children": []},
    }
    if not pid_str or not pid_str.isdigit():
        return artifacts

    pdir = Path(f"/proc/{pid_str}")
    if not pdir.is_dir():
        return artifacts

    artifacts["process_tree"] = build_process_tree(pid_str)
    basic = _read_proc_basic(pid_str)
    artifacts["exe"] = basic["exe"]
    artifacts["cwd"] = basic["cwd"]
    artifacts["user"] = basic["user"]
    artifacts["cmdline"] = basic["cmdline"]
    artifacts["comm"] = basic["comm"]
    artifacts["rss_kb"] = basic["rss_kb"]

    # 1. Binary hash & rescue of deleted/memfd in-RAM binary BEFORE kill!
    exe_link = basic["exe"]
    is_deleted = ("(deleted)" in exe_link) or ("memfd:" in exe_link) or exe_link.startswith(("/tmp/", "/dev/shm/", "/var/tmp/"))
    artifacts["exe_deleted_or_memfd"] = is_deleted
    exe_proc_path = pdir / "exe"
    try:
        artifacts["exe_sha256"] = sha256_file(exe_proc_path)
        if is_deleted:
            dest_bin = bundle_dir / f"ram_binary_pid{pid_str}.bin.quarantined"
            with open(exe_proc_path, "rb") as src_f, open(dest_bin, "wb") as dst_f:
                copied = 0
                while copied < 15 * 1024 * 1024:
                    chunk = src_f.read(65536)
                    if not chunk:
                        break
                    dst_f.write(chunk)
                    copied += len(chunk)
            os.chmod(dest_bin, 0o000)
            artifacts["ram_binary_saved"] = str(dest_bin)
    except OSError:
        pass

    # 2. Open File Descriptors (shows touched files, pipes, sockets)
    fd_dir = pdir / "fd"
    try:
        for fd_item in sorted(fd_dir.iterdir(), key=lambda x: int(x.name) if x.name.isdigit() else 9999)[:40]:
            try:
                target = os.readlink(fd_item)
                artifacts["open_fds"].append(f"fd/{fd_item.name} -> {target}")
            except OSError:
                continue
    except OSError:
        pass

    # 3. Suspicious Memory Maps (memfd, /tmp, /dev/shm, deleted executable pages)
    try:
        maps_txt = (pdir / "maps").read_text(encoding="utf-8", errors="replace")
        seen_maps: set[str] = set()
        for mline in maps_txt.splitlines():
            if any(k in mline for k in ("memfd:", "/tmp/", "/dev/shm/", "/var/tmp/", "(deleted)")):
                clean_m = mline.strip()[:160]
                if clean_m not in seen_maps:
                    seen_maps.add(clean_m)
                    artifacts["suspicious_maps"].append(clean_m)
                    if len(artifacts["suspicious_maps"]) >= 15:
                        break
    except OSError:
        pass

    # 4. Environment Variable NAMES ONLY (never values — zero secret leakage!)
    try:
        raw_env = (pdir / "environ").read_bytes()
        keys = []
        for entry in raw_env.split(b"\x00"):
            if b"=" in entry:
                k = entry.split(b"=", 1)[0].decode("utf-8", errors="replace")
                if k:
                    keys.append(k)
        artifacts["env_keys"] = sorted(set(keys))[:35]
    except OSError:
        pass

    # 5. Active sockets for PID
    ss_out = run_cmd_safe(["ss", "-tnpH"], timeout=4)
    for line in ss_out.splitlines():
        if f"pid={pid_str}," in line or f"pid={pid_str})" in line:
            parts = line.split(None, 5)
            if len(parts) >= 5:
                artifacts["sockets"].append(f"{parts[0]} {parts[3]} -> {parts[4]}")
                if len(artifacts["sockets"]) >= 10:
                    break

    return artifacts


def correlate_recent_logs(container_name: str = "", source_ip: str = "", web_containers: list[str] | None = None) -> dict[str, list[str]]:
    """Gather ±2m correlated log lines from Nginx, container, auth.log, and auditd (if present)."""
    logs: dict[str, list[str]] = {}
    web_c = web_containers or ["nginx"]

    # 1. Nginx recent logs (prioritize lines matching source_ip or POST/PUT/4xx/5xx)
    for cname in web_c[:2]:
        out = run_cmd_safe(["docker", "logs", "--since", "2m", "--tail", "40", cname], timeout=4)
        if out:
            lines = out.splitlines()
            if source_ip:
                matched = [l for l in lines if source_ip in l]
                logs[f"web:{cname}"] = (matched or lines)[-12:]
            else:
                logs[f"web:{cname}"] = lines[-10:]

    # 2. Offending container recent logs
    if container_name and container_name not in web_c:
        cout = run_cmd_safe(["docker", "logs", "--since", "3m", "--tail", "25", container_name], timeout=4)
        if cout:
            logs[f"docker:{container_name}"] = cout.splitlines()[-12:]

    # 3. Kernel auditd recent execve lines (if readable)
    audit_path = Path("/var/log/audit/audit.log")
    if audit_path.is_file() and os.access(audit_path, os.R_OK):
        try:
            with open(audit_path, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                sz = fh.tell()
                fh.seek(max(0, sz - 24576))
                tail_txt = fh.read().decode("utf-8", errors="replace")
            alines = [l for l in tail_txt.splitlines() if "guardian_" in l or "EXECVE" in l]
            if alines:
                logs["auditd"] = [redact_secrets(l[:200]) for l in alines[-10:]]
        except OSError:
            pass

    return logs


def resolve_container_for_pid(pid_str: str) -> tuple[str, str]:
    """Return (container_name, container_ip) for a host PID, or ('', '') if host OS."""
    try:
        cgroup = Path(f"/proc/{pid_str}/cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "", ""
    m = re.search(r"(?:docker[-/]|containers/|cri-containerd-)([0-9a-f]{12,64})", cgroup)
    if not m:
        return "", ""
    cid_prefix = m.group(1)[:12]
    out = run_cmd_safe(["docker", "ps", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"], timeout=5)
    cname = ""
    for line in out.splitlines():
        parts = line.strip().split("\t", 1)
        if len(parts) == 2 and parts[0].startswith(cid_prefix):
            cname = parts[1]
            break
    if not cname:
        return "", ""
    insp = run_cmd_safe(["docker", "inspect", cname], timeout=5)
    cip = "-"
    if insp:
        try:
            info = json.loads(insp)[0]
            nets = (info.get("NetworkSettings") or {}).get("Networks") or {}
            for _, nd in nets.items():
                if (nd or {}).get("IPAddress"):
                    cip = nd["IPAddress"]
                    break
        except Exception:
            pass
    return cname, cip


def safe_contain_container(container_name: str, isolate_network: bool = False) -> tuple[bool, str]:
    """
    Reversibly contain ONLY the single offending Docker container.
    HOST SAFETY GUARANTEE: NEVER modifies host NICs, Tailscale, SSH, DNS, or host UFW!
    Protected infrastructure containers are never blindly paused.
    """
    if not container_name:
        return False, "Tidak ada container target"
    protected_raw = os.environ.get("SOC_PROTECTED_CONTAINERS", "")
    protected = set(DEFAULT_PROTECTED_CONTAINERS) | {c.strip() for c in protected_raw.split(",") if c.strip()}
    if container_name in protected:
        return False, f"PROTECTED ({container_name}) — Alert Only (anti-lockout)"

    p_out = run_cmd_safe(["docker", "pause", container_name], timeout=8)
    paused = container_name in p_out
    actions: list[str] = []
    if paused:
        actions.append(f"CONTAINER PAUSED ({container_name}) ✅")

    if isolate_network and paused:
        insp = run_cmd_safe(["docker", "inspect", container_name], timeout=5)
        if insp:
            try:
                info = json.loads(insp)[0]
                net_mode = (info.get("HostConfig") or {}).get("NetworkMode") or ""
                if net_mode != "host":
                    nets = list(((info.get("NetworkSettings") or {}).get("Networks") or {}).keys())
                    for nname in nets:
                        if nname and nname != "host":
                            run_cmd_safe(["docker", "network", "disconnect", nname, container_name], timeout=6)
                            actions.append(f"NET-ISOLATED:{nname}")
            except Exception:
                pass

    if actions:
        return True, " + ".join(actions)
    return False, f"Gagal pause {container_name}"


def freeze_collect_and_kill(
    pid_str: str,
    bundle_dir: Path,
    auto_mitigate: bool = True,
    dry_run: bool = False,
    isolate_container_net: bool = False,
) -> tuple[dict[str, Any], str, str, str]:
    """
    Enterprise DFIR response:
    1. SIGSTOP (freeze in RAM in < 1ms)
    2. Capture full volatile /proc/<pid> forensics + process tree + deleted binary
    3. SIGKILL process (and reversibly pause single offending container if containerized)
    Returns (artifacts, mitigation_status, container_name, container_ip).
    """
    bundle_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(bundle_dir, 0o700)
    except OSError:
        pass

    cname, cip = resolve_container_for_pid(pid_str) if pid_str.isdigit() else ("", "")
    my_pid = os.getpid()
    froze = False

    if pid_str.isdigit() and int(pid_str) > 1 and int(pid_str) != my_pid and auto_mitigate and not dry_run:
        try:
            os.kill(int(pid_str), signal.SIGSTOP)
            froze = True
        except (ProcessLookupError, PermissionError, OSError):
            froze = False

    # Capture volatile RAM state while frozen!
    artifacts = capture_volatile_proc_artifacts(pid_str, bundle_dir)

    if not auto_mitigate:
        if froze:
            try:
                os.kill(int(pid_str), signal.SIGCONT)
            except OSError:
                pass
        return artifacts, "Alert Only (DFIR Captured)", cname, cip

    if dry_run:
        return artifacts, "Akan SIGSTOP->DFIR->SIGKILL (dry-run)", cname, cip

    # Execute final kill / single-container pause
    status = "Alert Only"
    if pid_str.isdigit() and int(pid_str) > 1 and int(pid_str) != my_pid:
        prefix = "SIGSTOP→DFIR→" if froze else "DFIR→"
        try:
            os.kill(int(pid_str), signal.SIGKILL)
            status = f"{prefix}AUTO-KILLED (SIGKILL) ✅"
            if cname:
                ok_c, c_msg = safe_contain_container(cname, isolate_network=isolate_container_net)
                if ok_c:
                    status = f"{prefix}AUTO-KILLED + {c_msg}"
        except ProcessLookupError:
            status = f"{prefix}Proses sudah berhenti"
        except PermissionError:
            if cname:
                _, status = safe_contain_container(cname, isolate_network=isolate_container_net)
            else:
                status = "DFIR Captured (Butuh root untuk kill)"
        except Exception as exc:
            status = f"Gagal kill ({type(exc).__name__})"

    return artifacts, status, cname, cip


# ==============================================================================
# Case & Storyline Builder
# ==============================================================================


def generate_case_id() -> str:
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    rand = secrets.token_hex(2).upper()
    return f"CASE-{ts}-{rand}"


def render_storyline_markdown(rec: dict[str, Any]) -> str:
    sl = rec.get("storyline", {})
    geo = rec.get("source_geo", {})
    ti = rec.get("threat_intel", {})
    lines = [
        f"# {rec['case_id']} — {rec['title']}",
        "",
        f"- **Waktu:** {rec['created_at']}",
        f"- **Severity:** `{rec['severity']}`",
        f"- **Kategori:** `{rec['category']}`",
        f"- **MITRE ATT&CK:** `{rec.get('mitre_id', '-')}` — {rec.get('mitre_name', '-')}",
        f"- **Mitigasi:** {rec.get('mitigation_status', '-')}",
        f"- **Simulasi:** {'Ya' if rec.get('is_simulated') else 'Tidak (Insiden Nyata)'}",
        "",
        "## 1. Attribution & Threat Intelligence",
        f"- **Source / Attacker IP:** `{rec.get('source_ip') or '-'}`",
        f"- **Destination / C2 IP:** `{rec.get('dest_ip') or '-'}`",
        f"- **GeoIP / ISP:** {geo.get('country', '-')} ({geo.get('country_code', '-')}) · {geo.get('city', '-')} · {geo.get('isp', '-')} ({geo.get('asn', '-')})",
        f"- **Threat Intel Match:** {'⚠️ MATCH (' + str(ti.get('source', '')) + ' — ' + str(ti.get('malware', '')) + ')' if ti.get('matched') else 'Tidak terdaftar di feed IOC lokal'}",
        f"- **Container:** `{rec.get('container_name') or 'Host OS'}` (`{rec.get('container_ip') or '-'}`)",
        "",
        "## 2. Kronologi Serangan (Storyline)",
    ]
    for step in sl.get("timeline", []):
        lines.append(f"1. **[{step.get('stage', 'STEP')}]** {step.get('detail', '-')}")

    tree = sl.get("process_tree", {})
    if tree.get("ancestry"):
        lines.extend(["", "## 3. Pohon Proses (Process Lineage)", "```text"])
        for idx, n in enumerate(tree["ancestry"]):
            indent = "  " * idx + ("└─► " if idx > 0 else "")
            lines.append(f"{indent}{n.get('comm', '-')} (PID {n.get('pid', '-')}, user={n.get('user', '-')}) :: {n.get('cmdline', '-')}")
        lines.append("```")

    vol = sl.get("volatile_ram", {})
    if vol:
        lines.extend(
            [
                "",
                "## 4. Bukti RAM Volatile (Diambil Sebelum Kill)",
                f"- **Binary:** `{vol.get('exe', '-')}` (SHA-256: `{vol.get('exe_sha256', '-')}`)",
                f"- **Workdir (CWD):** `{vol.get('cwd', '-')}`",
                f"- **Deleted/Memfd Binary Diselamatkan:** `{vol.get('ram_binary_saved') or 'Tidak ada'}`",
            ]
        )
        if vol.get("open_fds"):
            lines.append("- **Open FDs (sample):** `" + "`, `".join(vol["open_fds"][:8]) + "`")
        if vol.get("suspicious_maps"):
            lines.append("- **Suspicious Memory Maps:** `" + "`, `".join(vol["suspicious_maps"][:5]) + "`")
        if vol.get("sockets"):
            lines.append("- **Active Sockets:** `" + "`, `".join(vol["sockets"][:5]) + "`")

    logs = sl.get("correlated_logs", {})
    if logs:
        lines.extend(["", "## 5. Korelasi Log Sekitar Kejadian"])
        for src, llist in logs.items():
            lines.append(f"### {src}")
            lines.append("```text")
            lines.extend(llist[:12])
            lines.append("```")
    return "\n".join(lines) + "\n"


def record_incident(
    store: SocStore,
    *,
    severity: str,
    category: str,
    title: str,
    mitigation_status: str,
    source_ip: str = "",
    dest_ip: str = "",
    container_name: str = "",
    container_ip: str = "",
    pid: str = "",
    user_name: str = "",
    cmdline: str = "",
    reason: str = "",
    volatile_artifacts: dict[str, Any] | None = None,
    correlated_logs: dict[str, list[str]] | None = None,
    extra_timeline: list[dict[str, str]] | None = None,
    is_simulated: bool = False,
    allow_geo_network: bool = True,
    case_id: str | None = None,
    bundle_dir: Path | None = None,
) -> dict[str, Any]:
    cid = case_id or generate_case_id()
    bdir = bundle_dir or (INCIDENTS_DIR / cid)
    bdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(bdir, 0o700)
    except OSError:
        pass

    mitre_id, mitre_name = MITRE_CATALOG.get(category, ("T1059", "Suspicious Activity"))
    lookup_ip = dest_ip if is_public_ip(dest_ip) else (source_ip if is_public_ip(source_ip) else (source_ip or dest_ip))
    geo = store.get_geoip(lookup_ip, allow_network=(allow_geo_network and not is_simulated)) if lookup_ip else {}
    ti = store.lookup_ioc(lookup_ip) if lookup_ip else {"matched": False}
    if not ti.get("matched") and volatile_artifacts and volatile_artifacts.get("exe_sha256", "-") != "-":
        ti_hash = store.lookup_ioc(volatile_artifacts["exe_sha256"])
        if ti_hash.get("matched"):
            ti = ti_hash

    vol = volatile_artifacts or {}
    timeline: list[dict[str, str]] = []
    if extra_timeline:
        timeline.extend(extra_timeline)
    else:
        if source_ip:
            geo_txt = f" ({geo.get('country_code', '')} · {geo.get('isp', '')})" if geo.get("country_code") else ""
            timeline.append({"stage": "ORIGIN", "detail": f"Aktivitas berasal dari IP {source_ip}{geo_txt}"})
        if container_name:
            timeline.append({"stage": "SCOPE", "detail": f"Terjadi di container Docker '{container_name}' ({container_ip or '-'})"})
        if pid or cmdline:
            timeline.append(
                {
                    "stage": "EXECUTION",
                    "detail": f"PID {pid or '-'} ({user_name or '-'}) menjalankan: {redact_secrets(cmdline)[:180]}",
                }
            )
        if dest_ip:
            timeline.append({"stage": "NETWORK", "detail": f"Koneksi/tujuan ke {dest_ip}"})
        if reason:
            timeline.append({"stage": "DETECTION", "detail": reason})
        timeline.append({"stage": "MITIGATION", "detail": mitigation_status})

    payload_analysis = analyze_payload_forensics(
        cmdline, store=store, allow_geo_network=(allow_geo_network and not is_simulated)
    ) if cmdline and cmdline != "-" else {}

    storyline = {
        "reason": reason,
        "timeline": timeline,
        "process_tree": vol.get("process_tree", {}),
        "volatile_ram": {k: v for k, v in vol.items() if k != "process_tree"},
        "correlated_logs": correlated_logs or {},
        "payload_analysis": payload_analysis,
    }

    rec: dict[str, Any] = {
        "case_id": cid,
        "created_at": now_iso(),
        "created_ts": time.time(),
        "severity": severity.upper(),
        "category": category,
        "mitre_id": mitre_id,
        "mitre_name": mitre_name,
        "title": title,
        "source_ip": source_ip,
        "dest_ip": dest_ip,
        "source_geo": geo,
        "threat_intel": ti,
        "container_name": container_name,
        "container_ip": container_ip,
        "pid": str(pid),
        "user_name": user_name,
        "cmdline": redact_secrets(cmdline),
        "mitigation_status": mitigation_status,
        "is_simulated": is_simulated,
        "resolved": ("RESOLVED" in mitigation_status.upper()) or ("TERHAPUS" in title.upper()),
        "bundle_path": str(bdir),
        "storyline": storyline,
    }

    # Save JSON + Markdown forensic bundle to disk (chmod 600)
    try:
        jpath = bdir / "storyline.json"
        mpath = bdir / "storyline.md"
        jpath.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
        mpath.write_text(render_storyline_markdown(rec), encoding="utf-8")
        os.chmod(jpath, 0o600)
        os.chmod(mpath, 0o600)
    except OSError:
        pass

    store.save_incident(rec)
    return rec


def format_storyline_telegram_footer(rec: dict[str, Any]) -> str:
    """Compact Storyline + Attribution + Web SOC link appended to Telegram alerts."""
    cid = rec["case_id"]
    geo = rec.get("source_geo") or {}
    ti = rec.get("threat_intel") or {}
    lan_url, ts_url = get_soc_web_urls()
    parts = [f"🆔 <b>Case:</b> <code>{html.escape(cid)}</code> · <code>{html.escape(rec.get('mitre_id', '-'))}</code>"]
    if geo.get("country") and geo.get("country_code") not in ("", "LOCAL", "??"):
        parts.append(
            f"🌍 <b>Lokasi/ISP:</b> {html.escape(str(geo.get('country')))} ({html.escape(str(geo.get('city', '-')))}) · "
            f"{html.escape(str(geo.get('isp', '-'))[:40])}"
        )
    if ti.get("matched"):
        parts.append(
            f"☠️ <b>Threat Intel:</b> COCOK di <code>{html.escape(str(ti.get('source', '')))}</code> "
            f"({html.escape(str(ti.get('malware', '')))})"
        )
    vol = (rec.get("storyline") or {}).get("volatile_ram") or {}
    if vol.get("ram_binary_saved"):
        parts.append(f"🧠 <b>RAM Binary Diselamatkan:</b> <code>SHA256 {html.escape(str(vol.get('exe_sha256', ''))[:16])}…</code>")
    pa = (rec.get("storyline") or {}).get("payload_analysis") or {}
    if pa.get("urls"):
        first_u = pa["urls"][0].get("defanged") or pa["urls"][0].get("url", "")
        parts.append(f"🔗 <b>URL Payload:</b> <code>{html.escape(first_u[:90])}</code>")
    if pa.get("intent_steps"):
        top_t = ", ".join(s.get("mitre_id", "") for s in pa["intent_steps"][:4] if s.get("mitre_id"))
        if top_t:
            parts.append(f"🎯 <b>Teknik Terdeteksi:</b> <code>{html.escape(top_t)}</code>")
    parts.append(f"🔎 <b>Storyline Web:</b> <code>{html.escape(lan_url)}/#case/{html.escape(cid)}</code>")
    if ts_url:
        parts.append(f"🔐 <b>Via Tailscale:</b> <code>{html.escape(ts_url)}/#case/{html.escape(cid)}</code>")
    return "\n".join(parts)


# ==============================================================================
# Automated Payload De-Obfuscation, IOC Extractor & Safe Evidence ZIP Packager
# ==============================================================================


def defang_ioc(value: str) -> str:
    """Safely defang URLs/IPs/domains so analysts never accidentally click live malware links."""
    out = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
    out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
    return out.replace(".", "[.]")


def _try_decode_b64_snippet(b64_str: str) -> str:
    clean = re.sub(r"\s+", "", b64_str)
    if len(clean) < 12 or len(clean) > 8192:
        return ""
    pad = "=" * ((4 - len(clean) % 4) % 4)
    try:
        raw = base64.b64decode(clean + pad, validate=False)
    except Exception:
        return ""
    if not raw:
        return ""
    # PowerShell -EncodedCommand uses UTF-16LE (many null bytes at odd indices)
    if b"\x00" in raw[:32] and len(raw) % 2 == 0:
        try:
            txt = raw.decode("utf-16le", errors="strict")
            if sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt) >= len(txt) * 0.75:
                return txt.strip()[:800]
        except Exception:
            pass
    try:
        txt = raw.decode("utf-8", errors="ignore").strip()
        if txt and sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt) >= len(txt) * 0.75:
            return txt[:800]
    except Exception:
        pass
    return ""


def deobfuscate_payload(raw_text: str) -> tuple[str, list[dict[str, str]], bool]:
    """
    Reverse common AI/attacker payload obfuscation:
    - URL encoding (%27, %20), ${IFS}/$IFS
    - Quote-splitting (c''url, w""get) & PowerShell backtick evasion (`D`o`w`n`l`o`a`d)
    - String concatenation ('ht' + 'tp://...', 'Amsi'+'Utils', "a"+"b")
    - Inline Base64 / PowerShell -EncodedCommand decoding
    """
    if not raw_text:
        return "", [], False

    text = raw_text.strip()
    if "%" in text:
        try:
            text = urllib.parse.unquote(text)
        except Exception:
            pass

    text = re.sub(r"\$\{?IFS\}?", " ", text)
    # Remove PowerShell backtick obfuscation inside words (not newline escapes like `n `r `t)
    text = re.sub(r"`([A-Za-z])(?<!`[nrt0abfv])", r"\1", text)
    # Collapse empty quote pairs (c''url -> curl)
    text = text.replace("''", "").replace('""', "")

    # Collapse string concatenation across quotes iteratively ('ht' + 'tp://' -> 'http://')
    for _ in range(10):
        nxt = re.sub(r"'\s*\+\s*'", "", text)
        nxt = re.sub(r'"\s*\+\s*"', "", nxt)
        if nxt == text:
            break
        text = nxt

    # Decode inline Base64 blocks (-EncodedCommand / -enc / base64_decode / echo ... | base64 -d)
    decoded_b64: list[dict[str, str]] = []
    b64_patterns = [
        ("PowerShell -EncodedCommand", re.compile(r"(?:^|\s)-(?:enc|encodedcommand|e)\s+([A-Za-z0-9+/=]{16,})", re.IGNORECASE)),
        ("PHP/JS base64_decode", re.compile(r"base64_decode\s*\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]", re.IGNORECASE)),
        ("Shell base64 -d", re.compile(r"echo\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?\s*\|\s*base64\s+(?:-d|--decode)", re.IGNORECASE)),
    ]
    seen_b64: set[str] = set()
    for label, pat in b64_patterns:
        for m in pat.finditer(text):
            b64_val = m.group(1)
            if b64_val in seen_b64:
                continue
            seen_b64.add(b64_val)
            dec = _try_decode_b64_snippet(b64_val)
            if dec:
                decoded_b64.append({"method": label, "decoded": redact_secrets(dec)})

    was_obfuscated = (text != raw_text.strip()) or bool(decoded_b64)
    return text, decoded_b64, was_obfuscated


def analyze_payload_forensics(
    raw_text: str,
    store: SocStore | None = None,
    allow_geo_network: bool = True,
) -> dict[str, Any]:
    """
    Full SOC Analyst Payload Breakdown:
    - De-obfuscates string-split/concat/base64 payloads
    - Extracts URLs (raw + defanged + filenames), IPs (+ Threat Intel & GeoIP), Domains (+ Threat Intel), Dropped Paths
    - Translates attacker techniques into clear step-by-step Indonesian intent with MITRE ATT&CK tags
    """
    if not raw_text or raw_text.strip() in ("", "-"):
        return {}

    deobf, decoded_b64, was_obfuscated = deobfuscate_payload(raw_text)
    combined = deobf + ("\n" + "\n".join(x["decoded"] for x in decoded_b64) if decoded_b64 else "")

    # 1. Extract URLs & downloaded filenames
    urls: list[dict[str, str]] = []
    seen_urls: set[str] = set()
    for m in re.finditer(r"https?://[^\s'\"\)\];,<>`]+", combined, re.IGNORECASE):
        u = m.group(0).rstrip(".,;)'\"")
        if u in seen_urls:
            continue
        seen_urls.add(u)
        parsed = urllib.parse.urlparse(u)
        fname = Path(parsed.path).name if parsed.path and parsed.path != "/" else "-"
        urls.append(
            {
                "url": u,
                "defanged": defang_ioc(u),
                "host": parsed.hostname or "-",
                "filename": fname,
            }
        )

    # 2. Extract IPv4 addresses
    ips: list[dict[str, Any]] = []
    seen_ips: set[str] = set()
    for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", combined):
        ip_s = m.group(1)
        if ip_s in seen_ips or ip_s in ("0.0.0.0", "127.0.0.1", "255.255.255.255"):
            continue
        try:
            ipaddress.ip_address(ip_s)
        except ValueError:
            continue
        seen_ips.add(ip_s)
        ti = store.lookup_ioc(ip_s) if store else {"matched": False}
        geo = store.get_geoip(ip_s, allow_network=allow_geo_network) if store else {}
        ips.append(
            {
                "ip": ip_s,
                "defanged": defang_ioc(ip_s),
                "country": geo.get("country", "-"),
                "country_code": geo.get("country_code", ""),
                "isp": geo.get("isp", "-"),
                "threat_intel": ti,
            }
        )

    # 3. Extract Domains (from URLs + DNS exfil / nslookup / dig / quoted suffix like '.elosrce.zmim.cc')
    domains: list[dict[str, Any]] = []
    seen_doms: set[str] = set()
    dom_candidates: list[str] = [u["host"] for u in urls if u["host"] != "-"]
    # Dynamic DNS exfil patterns like `.elosrce.zmim.cc` or `nslookup foo.bar.cc 84.200.89.62`
    for m in re.finditer(r"['\"]([a-zA-Z0-9._-]*\.[a-zA-Z0-9-]+\.[a-zA-Z]{2,12})['\"]", combined):
        d = m.group(1).lstrip(".").lower()
        if not d.startswith(("system.", "microsoft.", "windows.")):
            dom_candidates.append(d)
    for m in re.finditer(r"\b(?:nslookup|dig|host)\s+(?:@\S+\s+)?([a-zA-Z0-9._-]+\.[a-zA-Z]{2,12})\b", combined, re.IGNORECASE):
        dom_candidates.append(m.group(1).lstrip(".").lower())

    for cand in dom_candidates:
        d = cand.strip().lower().lstrip(".")
        if not d or "." not in d or d in seen_doms:
            continue
        # Skip raw IPv4 or common code file extensions mistaken for domains
        try:
            ipaddress.ip_address(d)
            continue
        except ValueError:
            pass
        if d.endswith((".exe", ".dll", ".cs", ".bin", ".ps1", ".sh", ".py", ".php", ".js", ".txt", ".json", ".xml", ".zip", ".log", ".so")):
            continue
        if any(d.startswith(p) for p in ("system.", "microsoft.", "net.", "management.", "automation.", "diagnostics.")):
            continue
        seen_doms.add(d)
        ti = store.lookup_ioc(d) if store else {"matched": False}
        domains.append({"domain": d, "defanged": defang_ioc(d), "threat_intel": ti})

    # 4. Extract Dropped / Targeted File Paths (Windows & Linux)
    dropped_paths: list[str] = []
    seen_paths: set[str] = set()
    for m in re.finditer(r"([A-Za-z]:\\[^\s'\"\)\];,<>]+)", combined):
        p = m.group(1).rstrip(".,;)'\"")
        if p not in seen_paths:
            seen_paths.add(p)
            dropped_paths.append(p)
    for m in re.finditer(r"(/(?:tmp|dev/shm|var/tmp|var/www|etc|proc)/[^\s'\"\)\];,<>]+)", combined):
        p = m.group(1).rstrip(".,;)'\"")
        if p not in seen_paths:
            seen_paths.add(p)
            dropped_paths.append(p)

    # 5. Step-by-Step Plain-Indonesian Attacker Intent & Technique Breakdown
    intent_steps: list[dict[str, str]] = []
    rules: list[tuple[str, str, str, str, re.Pattern[str] | None]] = [
        (
            "T1027",
            "Obfuskasi & Penyembunyian Kode",
            "Penyerang memecah string perintah ('ht'+'tp', 'Down'+'load', 'Amsi'+'Utils', $IFS, atau Base64) untuk mengelabui deteksi signature standar.",
            "String concatenation / encoding terdeteksi & berhasil didekode otomatis",
            None,  # checked via was_obfuscated
        ),
        (
            "T1562.001",
            "AMSI / Defense Evasion (Melumpuhkan Proteksi)",
            "Mencoba mematikan mekanisme inspeksi antivirus/AMSI atau menghentikan proteksi keamanan agar payload berbahaya bisa berjalan bebas.",
            "AmsiUtils / amsiInitFailed / Anti-Tamper",
            re.compile(r"AmsiUtils|amsiInitFailed|Set-MpPreference|pkill[^\n]{0,60}guardian|crontab\s+-r", re.IGNORECASE),
        ),
        (
            "T1105",
            "Unduh Payload Tahap Lanjutan (Downloader)",
            "Menghubungi server penyerang untuk mengunduh file/skrip/shellcode tahap kedua ke memori atau folder temp.",
            ", ".join(u["filename"] for u in urls if u["filename"] != "-") or "DownloadFile / DownloadString / curl / wget",
            re.compile(r"DownloadFile|DownloadString|DownloadData|WebClient|Invoke-WebRequest|\b(?:curl|wget)\b[^\n]{0,120}https?://|file_get_contents\s*\(\s*['\"]https?://", re.IGNORECASE),
        ),
        (
            "T1620",
            "In-Memory / Fileless Execution & Reflection",
            "Mengompilasi kode (C# Add-Type) atau memuat shellcode/skrip langsung di RAM tanpa menyentuh disk (fileless) memakai refleksi method.",
            "Add-Type / Reflection GetMethods() / DownloadData / memfd / eval / curl|bash",
            re.compile(r"Add-Type|GetMethods\(\)|DownloadData|Invoke-Expression|\bIEX\b|\|\s*(?:ba|da|z)?sh\b|eval\s*\(\s*(?:base64_decode|gzinflate)|memfd:", re.IGNORECASE),
        ),
        (
            "T1059",
            "Eksekusi Binary / Reverse Shell",
            "Menjalankan executable yang baru diunduh atau membuka sesi shell interaktif jarak jauh ke server penyerang.",
            "Process::Start / Reverse Shell / Command Execution",
            re.compile(r"Process\]::Start|/dev/(?:tcp|udp)/|\b(?:ba)?sh\s+-i|nc(?:at)?\b[^\n]{0,60}-e|chmod\s+\+x|child_process", re.IGNORECASE),
        ),
        (
            "T1071.004",
            "DNS Exfiltration / C2 Callback",
            "Mengirim sinyal status keberhasilan atau pesan error eksekusi keluar melalui query DNS (subdomain dinamis) langsung ke server DNS penyerang.",
            ", ".join(d["defanged"] for d in domains[:2]) or "nslookup / dig ke IP DNS asing",
            re.compile(r"\b(?:nslookup|dig)\b[^\n]{0,160}\d{1,3}(?:\.\d{1,3}){3}", re.IGNORECASE),
        ),
        (
            "T1003",
            "Memory Dump / Pencurian Kredensial",
            "Mencoba membaca memori proses atau file rahasia (.env / /proc/*/environ / heapdump) untuk mencuri token & password.",
            "gcore / /proc/*/mem / /proc/*/environ / heapdump",
            re.compile(r"\bgcore\b|/proc/(?:\d+|\*)/(?:mem|environ)|/actuator/heapdump|/debug/pprof/heap", re.IGNORECASE),
        ),
        (
            "T1497",
            "Keep-Alive / Hold Process di Memori",
            "Menahan proses tetap hidup di memori dalam waktu lama (mis. Start-Sleep 3600 detik) agar shellcode/implant di RAM tetap aktif.",
            "Start-Sleep / background hold",
            re.compile(r"Start-Sleep\s+(?:-Seconds\s+)?\d{3,}|nohup\b", re.IGNORECASE),
        ),
    ]

    for mitre_id, name, desc, evidence, pat in rules:
        if pat is None:
            if was_obfuscated:
                intent_steps.append({"mitre_id": mitre_id, "technique": name, "explanation": desc, "evidence": evidence})
        elif pat.search(combined):
            intent_steps.append({"mitre_id": mitre_id, "technique": name, "explanation": desc, "evidence": evidence})

    # Plain-language summary sentence
    if intent_steps:
        url_note = f" (target unduhan: {', '.join(u['filename'] for u in urls if u['filename']!='-')})" if any(u["filename"] != "-" for u in urls) else ""
        c2_note = f" dengan C2/DNS ke {', '.join(i['defanged'] for i in ips[:2])}" if ips else ""
        summary = f"Teridentifikasi {len(intent_steps)} teknik serangan aktif{url_note}{c2_note}."
    else:
        summary = "Tidak ditemukan pola stager/obfuskasi khusus pada teks perintah."

    return {
        "was_obfuscated": was_obfuscated,
        "summary": summary,
        "deobfuscated": redact_secrets(deobf)[:4000],
        "decoded_base64": decoded_b64[:5],
        "urls": urls[:15],
        "ips": ips[:15],
        "domains": domains[:15],
        "dropped_paths": dropped_paths[:15],
        "intent_steps": intent_steps,
    }


def build_safe_evidence_zip(
    sample_path: Path,
    original_name: str,
    metadata: dict[str, Any],
    password: str = "infected",
    max_bytes: int = 25 * 1024 * 1024,
) -> tuple[bytes, str]:
    """
    Package a quarantined/rescued malware sample safely into a password-protected ZIP
    (industry standard password: `infected`) without EVER executing or unlocking the server copy.
    Returns (zip_bytes, download_filename).
    """
    if not sample_path.is_file():
        raise FileNotFoundError("File bukti tidak ditemukan di disk")
    st = sample_path.lstat()
    if st.st_size > max_bytes:
        raise ValueError(f"Ukuran file melebihi batas aman ekspor ({max_bytes // (1024*1024)} MB)")

    safe_base = re.sub(r"[^A-Za-z0-9._-]", "_", Path(original_name).name)[:80] or "evidence"
    sample_entry_name = f"{safe_base}.sample.disabled"
    zip_filename = f"{safe_base}.infected.zip"

    # Safely read locked (chmod 000) file into memory, ALWAYS restoring chmod 000 in finally!
    prev_mode = st.st_mode & 0o7777
    sample_bytes = b""
    try:
        if prev_mode == 0:
            os.chmod(sample_path, 0o400)
        sample_bytes = sample_path.read_bytes()
    finally:
        if prev_mode == 0:
            try:
                os.chmod(sample_path, 0o000)
            except OSError:
                pass

    fsha = hashlib.sha256(sample_bytes).hexdigest()
    manifest = {
        "exported_at": now_iso(),
        "warning": "MALWARE/EVIDENCE SAMPLE — DO NOT EXECUTE ON PRODUCTION HOST. ANALYZE ONLY IN ISOLATED SANDBOX.",
        "zip_password": password,
        "sample_file_inside_zip": sample_entry_name,
        "sha256": fsha,
        "size_bytes": len(sample_bytes),
        **metadata,
    }
    readme_txt = (
        "====================================================================\n"
        "  GUARDIAN SOC — SAFE FORENSIC EVIDENCE PACKAGE\n"
        "====================================================================\n"
        f"Exported At : {manifest['exported_at']}\n"
        f"Sample Name : {sample_entry_name}\n"
        f"SHA-256     : {fsha}\n"
        f"Size        : {len(sample_bytes)} bytes\n"
        f"ZIP Password: {password}\n"
        "\n"
        "PERINGATAN KEAMANAN:\n"
        "- File sampel sudah diubah ekstensinya menjadi `.sample.disabled` agar tidak\n"
        "  tereksekusi tidak sengaja saat diekstrak.\n"
        "- Buka/analisis HANYA di VM sandbox terisolasi atau analisis statis\n"
        "  (strings, sha256sum, VirusTotal, Ghidra, CyberChef).\n"
    )

    with tempfile.TemporaryDirectory(prefix="guardian-zip-") as tmpd:
        tdir = Path(tmpd)
        os.chmod(tdir, 0o700)
        (tdir / sample_entry_name).write_bytes(sample_bytes)
        (tdir / "evidence_manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        (tdir / "README-ANALYST.txt").write_text(readme_txt, encoding="utf-8")

        zip_out = tdir / zip_filename
        zip_bin = shutil.which("zip")
        if zip_bin:
            res = subprocess.run(
                [zip_bin, "-q", "-P", password, str(zip_out), sample_entry_name, "evidence_manifest.json", "README-ANALYST.txt"],
                cwd=str(tdir),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if res.returncode == 0 and zip_out.is_file():
                return zip_out.read_bytes(), zip_filename

        # Fallback to stdlib ZIP (still renamed .sample.disabled so safe from accidental execution)
        with zipfile.ZipFile(zip_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(tdir / sample_entry_name, sample_entry_name)
            zf.write(tdir / "evidence_manifest.json", "evidence_manifest.json")
            zf.write(tdir / "README-ANALYST.txt", "README-ANALYST.txt")
        return zip_out.read_bytes(), f"{safe_base}.evidence.zip"
