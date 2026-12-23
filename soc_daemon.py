#!/usr/bin/env python3
"""
Guardian SOC Real-Time Kernel Event Daemon:
1. Linux kernel `inotify` (< 50ms latency, 0% CPU when idle, pure stdlib + ctypes libc):
   - Real-time webshell / backdoor / dropper auto-quarantine in /tmp, /dev/shm, /var/tmp, /var/www
   - Anti-Ransomware Canary Honeypot Trap (.00_aaa_guardian_canary.*) + mass-encrypt burst detector
2. Anti-Lateral Movement & Container Escape monitor (15s lightweight sweep):
   - Detects internal port scanning / pivoting (22, 3306, 5432, 6379, 8728, 2375) & nsenter escape
3. Kernel `auditd` tailer (auto-activates when /var/log/audit/audit.log is readable):
   - Catches sub-second (< 0.1s) hit-and-run AI commands that finish before cron polling
4. Daily Threat Intelligence feed sync (Abuse.ch Feodo + Spamhaus DROP + URLhaus)

HOST SAFETY GUARANTEE:
- NEVER alters host firewall/UFW/Tailscale/SSH/DNS/internet.
- Container containment ONLY touches the single confirmed offending non-protected container.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import html
import os
import re
import select
import struct
import subprocess
import threading
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import monitor
import security_watcher as sw
import soc_engine

# Linux inotify constants
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_NONBLOCK = 0x00000800

CANARY_MASK = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
DROP_MASK = IN_CLOSE_WRITE | IN_MOVED_TO

CANARY_FILENAMES = (
    ".00_aaa_guardian_canary.docx",
    ".00_aaa_guardian_canary.xlsx",
    ".00_aaa_guardian_canary.txt",
)
CANARY_MAGIC = b"GUARDIAN-SOC-ANTI-RANSOMWARE-CANARY-DO-NOT-MODIFY\n"

RANSOM_EXTS = {
    ".locked",
    ".enc",
    ".encrypted",
    ".crypt",
    ".crypted",
    ".ransom",
    ".wncry",
    ".lockbit",
    ".blackcat",
    ".akira",
    ".ryuk",
}

SENSITIVE_LATERAL_PORTS = {22, 23, 3306, 5432, 6379, 8728, 8729, 2375, 2376, 9200, 27017}

LATERAL_WHITELIST_COMMS = {
    "dockerd",
    "docker-proxy",
    "containerd",
    "tailscaled",
    "sshd",
    "nginx",
    "postgres",
    "mariadbd",
    "mysqld",
    "redis-server",
    "cloudflared",
    "go2rtc",
    "casaos",
    "casaos-gateway",
    "casaos-app-mana",
    "portainer",
    "dozzle",
    "systemd",
    "avahi-daemon",
    "NetworkManager",
    "agy",
    "chrome",
    "chromium",
    "firefox",
    "code",
    "node",
    "php-fpm",
    "uvicorn",
    "gunicorn",
    "java",
    "beam.smp",
    "go-whatsapp-web",
}

CONTAINER_ESCAPE_PATTERNS = [
    re.compile(r"\bnsenter\b[^\n]{0,120}(?:-t\s*1|--target(?:=|\s+)1|--mount=/proc/1)", re.IGNORECASE),
    re.compile(r"\bunshare\b[^\n]{0,80}(?:-r|--map-root-user)[^\n]{0,80}(?:chroot|mount|/bin/(?:ba)?sh)", re.IGNORECASE),
    re.compile(r"curl[^\n]{0,120}--unix-socket\s+/var/run/docker\.sock", re.IGNORECASE),
]


class InotifyWatcher:
    """Minimal zero-dependency Linux inotify wrapper via ctypes libc."""

    def __init__(self) -> None:
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        self._libc = ctypes.CDLL(libc_name, use_errno=True)
        self._libc.inotify_init1.argtypes = [ctypes.c_int]
        self._libc.inotify_init1.restype = ctypes.c_int
        self._libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._libc.inotify_add_watch.restype = ctypes.c_int
        self._libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        self._libc.inotify_rm_watch.restype = ctypes.c_int
        self.fd = self._libc.inotify_init1(IN_NONBLOCK)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self.wd_map: dict[int, tuple[Path, str]] = {}

    def add_watch(self, path: Path, mask: int, role: str) -> bool:
        if not path.is_dir():
            return False
        wd = self._libc.inotify_add_watch(self.fd, str(path).encode("utf-8"), mask)
        if wd < 0:
            return False
        self.wd_map[wd] = (path, role)
        return True

    def read_events(self, timeout: float = 1.0) -> list[tuple[Path, str, int, str]]:
        rlist, _, _ = select.select([self.fd], [], [], timeout)
        if not rlist:
            return []
        try:
            buf = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        except OSError:
            return []
        events: list[tuple[Path, str, int, str]] = []
        offset = 0
        hdr_size = struct.calcsize("iIII")
        while offset + hdr_size <= len(buf):
            wd, mask, _cookie, length = struct.unpack_from("iIII", buf, offset)
            offset += hdr_size
            raw_name = buf[offset : offset + length].rstrip(b"\x00")
            offset += length
            name = raw_name.decode("utf-8", errors="replace")
            if wd in self.wd_map:
                base_path, role = self.wd_map[wd]
                events.append((base_path, role, mask, name))
        return events

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass
            self.fd = -1


def init_canary_files(canary_dirs: list[Path]) -> list[Path]:
    """Create non-intrusive hidden Anti-Ransomware Canary traps in writable directories."""
    active_dirs: list[Path] = []
    for d in canary_dirs:
        try:
            d.mkdir(parents=True, exist_ok=True)
            os.chmod(d, 0o700)
            for fname in CANARY_FILENAMES:
                fpath = d / fname
                if not fpath.exists():
                    fpath.write_bytes(CANARY_MAGIC + f"path={fpath}\n".encode("utf-8"))
                    os.chmod(fpath, 0o600)
            active_dirs.append(d)
        except OSError:
            continue
    return active_dirs


def find_pid_touching_path(target_dir: Path) -> str:
    """Scan /proc/<pid>/fd and cwd rapidly to identify any process touching a canary directory."""
    my_pid = str(os.getpid())
    needle = str(target_dir)
    proc_root = Path("/proc")
    try:
        for entry in proc_root.iterdir():
            pid = entry.name
            if not pid.isdigit() or pid == my_pid or pid == "1":
                continue
            try:
                cwd = os.readlink(entry / "cwd")
                if needle in cwd:
                    return pid
            except OSError:
                pass
            try:
                for fd in (entry / "fd").iterdir():
                    try:
                        link = os.readlink(fd)
                        if needle in link:
                            return pid
                    except OSError:
                        continue
            except OSError:
                continue
    except OSError:
        pass
    return ""


def detect_lateral_movement_from_ss(ss_output: str) -> list[dict[str, Any]]:
    """
    Analyze `ss -tnpH` lines for internal port scanning / lateral pivoting.
    Pure function (easily unit-testable).
    """
    by_pid: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"comm": "unknown", "targets": set(), "sens_ports": set(), "sockets": [], "local_ips": set()}
    )
    for line in ss_output.splitlines():
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        state = parts[0]
        if state not in ("ESTAB", "SYN-SENT"):
            continue
        local, remote = parts[3], parts[4]
        proc_col = parts[5] if len(parts) > 5 else ""
        if ":" not in remote:
            continue
        r_ip, r_port_s = remote.rsplit(":", 1)
        r_ip_clean = r_ip.strip("[]")
        if not r_port_s.isdigit():
            continue
        r_port = int(r_port_s)

        # Only care about internal/LAN/Docker lateral targets (skip DNS port 53)
        if r_port == 53 or not r_ip_clean.startswith(("10.", "172.", "192.168.")):
            continue
        m_proc = re.search(r'\(\("([^"]+)",pid=(\d+)', proc_col)
        if not m_proc:
            continue
        comm, pid = m_proc.group(1), m_proc.group(2)
        if comm in LATERAL_WHITELIST_COMMS:
            continue

        entry = by_pid[pid]
        entry["comm"] = comm
        entry["targets"].add(r_ip_clean)
        entry["local_ips"].add(local.rsplit(":", 1)[0].strip("[]"))
        if r_port in SENSITIVE_LATERAL_PORTS:
            entry["sens_ports"].add(r_port)
        if len(entry["sockets"]) < 6:
            entry["sockets"].append(f"{local} -> {remote} ({state})")

    findings: list[dict[str, Any]] = []
    for pid, info in by_pid.items():
        # True-positive filter: require >= 4 internal targets WITH at least 1 sensitive port, OR >= 3 sensitive ports
        if (len(info["targets"]) >= 4 and len(info["sens_ports"]) >= 1) or len(info["sens_ports"]) >= 3:
            findings.append(
                {
                    "pid": pid,
                    "comm": info["comm"],
                    "local_ip": sorted(info["local_ips"])[0] if info["local_ips"] else "-",
                    "target_count": len(info["targets"]),
                    "targets": sorted(info["targets"])[:8],
                    "sensitive_ports": sorted(info["sens_ports"]),
                    "sockets": info["sockets"],
                    "reason": (
                        f"Proses {info['comm']} (PID {pid}) melakukan pemindaian/pivoting internal ke "
                        f"{len(info['targets'])} IP internal (port sensitif: {sorted(info['sens_ports']) or '-'})"
                    ),
                }
            )
    return findings


def parse_auditd_execve_line(line: str) -> str | None:
    """Decode auditd EXECVE line args (including hex-encoded args) into a readable command string."""
    if "type=EXECVE" not in line:
        return None
    args: list[tuple[int, str]] = []
    for m in re.finditer(r'\ba(\d+)=("([^"]*)"|([0-9A-Fa-f]{4,}))', line):
        idx = int(m.group(1))
        if m.group(3) is not None:
            val = m.group(3)
        else:
            try:
                val = bytes.fromhex(m.group(4)).decode("utf-8", errors="replace")
            except ValueError:
                val = m.group(4)
        args.append((idx, val))
    if not args:
        return None
    args.sort(key=lambda x: x[0])
    return " ".join(v for _, v in args).strip()


class GuardianRealtimeDaemon:
    """Runs kernel inotify, anti-ransomware canary, lateral movement, auditd tailer, and daily TI sync."""

    def __init__(self, store: soc_engine.SocStore, cfg: dict[str, Any]) -> None:
        self.store = store
        self.cfg = cfg
        self._stop = threading.Event()
        self._self_writing_canaries = False
        self._cooldowns: dict[str, float] = {}
        self._ransom_burst: deque[tuple[float, str]] = deque(maxlen=60)
        self._threads: list[threading.Thread] = []
        self._inotify: InotifyWatcher | None = None
        self.status: dict[str, Any] = {
            "started_at": soc_engine.now_iso(),
            "inotify_active": False,
            "canary_dirs": [],
            "watch_dirs": [],
            "auditd_active": False,
            "last_lateral_sweep": "-",
            "last_ti_sync": "-",
            "host_safety_guarantee": "ON (Host network/Tailscale/SSH/Internet NEVER locked down)",
        }

    def _on_cooldown(self, key: str, seconds: float = 90.0) -> bool:
        now = time.time()
        last = self._cooldowns.get(key, 0.0)
        if now - last < seconds:
            return True
        self._cooldowns[key] = now
        return False

    def start(self) -> None:
        canary_candidates = [
            Path("/DATA/AppData/.guardian_canary"),
            Path.home() / ".guardian_canary",
            soc_engine.BASE_DIR / ".guardian_canary",
            Path("/var/www/.guardian_canary"),
        ]
        active_canaries = init_canary_files(canary_candidates)
        self.status["canary_dirs"] = [str(p) for p in active_canaries]

        try:
            self._inotify = InotifyWatcher()
            for cdir in active_canaries:
                self._inotify.add_watch(cdir, CANARY_MASK, "canary")
            watched_drop: list[str] = []
            for d in self.cfg.get("watch_dirs", [Path("/tmp"), Path("/dev/shm"), Path("/var/tmp")]):
                if d.is_dir() and self._inotify.add_watch(d, DROP_MASK, "drop"):
                    watched_drop.append(str(d))
            self.status["watch_dirs"] = watched_drop
            self.status["inotify_active"] = True
        except Exception:
            self.status["inotify_active"] = False

        for name, target in (
            ("soc-inotify", self._loop_inotify),
            ("soc-lateral", self._loop_lateral_and_escape),
            ("soc-auditd", self._loop_auditd),
            ("soc-threat-intel", self._loop_threat_intel),
        ):
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        if self._inotify:
            self._inotify.close()

    def _send_telegram(self, msg: str) -> None:
        monitor.send_telegram(self.cfg["bot_token"], self.cfg["chat_id"], msg, dry_run=False)

    def _loop_inotify(self) -> None:
        if not self._inotify:
            return
        while not self._stop.is_set():
            events = self._inotify.read_events(timeout=1.0)
            for base_path, role, mask, name in events:
                if self._self_writing_canaries and role == "canary":
                    continue
                if role == "canary" and (not name or name.startswith(".00_aaa_guardian_canary")):
                    self._handle_canary_trip(base_path, name or "(directory)", mask)
                elif role == "drop" and name:
                    self._handle_realtime_drop(base_path / name)

    def _handle_canary_trip(self, canary_dir: Path, filename: str, mask: int) -> None:
        if self._on_cooldown(f"canary:{canary_dir}", seconds=30.0):
            return
        pid = find_pid_touching_path(canary_dir)
        cid = soc_engine.generate_case_id()
        bdir = soc_engine.INCIDENTS_DIR / cid
        vol: dict[str, Any] = {}
        mitigation = "CANARY RESTORED (Proses sudah selesai)"
        cname, cip = "", ""
        if pid:
            vol, mitigation, cname, cip = soc_engine.freeze_collect_and_kill(
                pid,
                bdir,
                auto_mitigate=self.cfg.get("auto_mitigate", True),
                dry_run=False,
                isolate_container_net=True,
            )

        # Immediately restore decoy canary files without re-triggering ourselves
        self._self_writing_canaries = True
        try:
            init_canary_files([canary_dir])
        finally:
            time.sleep(0.2)
            self._self_writing_canaries = False

        reason = f"File Jebakan Anti-Ransomware ({canary_dir / filename}) dimodifikasi/dihapus (mask=0x{mask:x})!"
        rec = soc_engine.record_incident(
            self.store,
            case_id=cid,
            bundle_dir=bdir,
            severity="CRITICAL",
            category="RANSOMWARE CANARY / MASS-ENCRYPT",
            title=f"RANSOMWARE CANARY TERPICU: {filename}",
            mitigation_status=mitigation,
            container_name=cname,
            container_ip=cip,
            pid=pid,
            user_name=str(vol.get("user", "-")),
            cmdline=str(vol.get("cmdline", "-")),
            reason=reason,
            volatile_artifacts=vol,
            correlated_logs=soc_engine.correlate_recent_logs(container_name=cname, web_containers=self.cfg.get("web_containers")),
        )
        header = sw.soc_header("🆘", "CRITICAL · ANTI-RANSOMWARE", "JEBAKAN RANSOMWARE TERPICU!", self.cfg["hostname"])
        body = [
            f"<pre>Target   : {html.escape(str(canary_dir / filename))}\n"
            f"PID      : {html.escape(pid or '-')}\n"
            f"Container: {html.escape(cname or 'Host OS')}\n"
            f"Mitigasi : {html.escape(mitigation)}</pre>",
            "",
            f"🔍 <b>Analisa:</b> {html.escape(reason)}",
            "",
            sw.DIVIDER,
            soc_engine.format_storyline_telegram_footer(rec),
        ]
        self._send_telegram("\n".join(header + body))

    def _handle_realtime_drop(self, fpath: Path) -> None:
        if not fpath.is_file() or fpath.is_symlink():
            return
        now = time.time()

        # Check ransomware mass-encrypt extension burst
        if fpath.suffix.lower() in RANSOM_EXTS:
            self._ransom_burst.append((now, str(fpath)))
            recent = [x for x in self._ransom_burst if now - x[0] <= 4.0]
            if len(recent) >= 12 and not self._on_cooldown("ransom_burst", seconds=60.0):
                pid = find_pid_touching_path(fpath.parent)
                cid = soc_engine.generate_case_id()
                bdir = soc_engine.INCIDENTS_DIR / cid
                vol, mitigation, cname, cip = (
                    soc_engine.freeze_collect_and_kill(pid, bdir, auto_mitigate=self.cfg.get("auto_mitigate", True), isolate_container_net=True)
                    if pid
                    else ({}, "BURST TERDETEKSI (PID sudah keluar)", "", "")
                )
                rec = soc_engine.record_incident(
                    self.store,
                    case_id=cid,
                    bundle_dir=bdir,
                    severity="CRITICAL",
                    category="RANSOMWARE CANARY / MASS-ENCRYPT",
                    title=f"Mass-Encrypt Ransomware Burst ({len(recent)} file / 4 dtk)",
                    mitigation_status=mitigation,
                    container_name=cname,
                    container_ip=cip,
                    pid=pid,
                    cmdline=str(vol.get("cmdline", fpath)),
                    reason=f"Terdeteksi {len(recent)} file berekstensi enkripsi dalam 4 detik (contoh: {fpath.name})",
                    volatile_artifacts=vol,
                )
                header = sw.soc_header("🆘", "CRITICAL · MASS-ENCRYPT", "DETEKSI ENKRIPSI MASSAL RANSOMWARE!", self.cfg["hostname"])
                self._send_telegram("\n".join(header + [f"🔍 {len(recent)} file terenkripsi dalam 4 detik di <code>{html.escape(str(fpath.parent))}</code>", "", soc_engine.format_storyline_telegram_footer(rec)]))
                return

        # Skip known safe temp prefixes
        if any(fpath.name.startswith(p) for p in sw.SKIP_DIR_PREFIXES):
            return
        if self._on_cooldown(f"drop:{fpath}", seconds=120.0):
            return

        policies = sw.get_active_policies(self.store)
        try:
            size_str = sw.fmt_size(fpath.lstat().st_size)
            fsha = sw.sha256_path(fpath)
        except OSError:
            size_str, fsha = "-", ""

        pol_decision, pol_reason = sw.match_file_policy(fpath, fsha, policies, store=self.store)
        if pol_decision == "BLOCK":
            threat: tuple[str, str] | None = ("ANALYST BLOCKLIST MATCH", pol_reason)
        elif pol_decision == "ALLOW":
            return
        else:
            threat = sw.inspect_file_for_threat(fpath, max_bytes=self.cfg.get("max_file_scan_bytes", 5 * 1024 * 1024))
        if not threat:
            return
        threat_type, detail = threat
        ff = sw.collect_file_forensics(fpath, web_containers=self.cfg.get("web_containers"))
        if not fsha:
            fsha = "-"

        action_status = "Alert Only"
        q_path: str | None = None
        if self.cfg.get("auto_mitigate", True):
            ok_q, action_status, q_dest, fsha = sw.quarantine_file(fpath, self.cfg["quarantine_dir"], detail)
            if ok_q:
                q_path = q_dest

        msg = sw.format_file_threat_alert(
            self.cfg["hostname"], str(fpath), size_str, fsha, threat_type, f"[REAL-TIME <50ms] {detail}", action_status, q_path, file_forensics=ff
        )
        rec = soc_engine.record_incident(
            self.store,
            severity="HIGH" if "AUTO-KARANTINA" in action_status else "CRITICAL",
            category="WEBSHELL / BACKDOOR",
            title=f"[Real-Time] {threat_type}: {fpath.name}",
            mitigation_status=action_status,
            source_ip=ff.get("upload_ip", ""),
            user_name=ff.get("owner", ""),
            cmdline=str(fpath),
            reason=f"[inotify <50ms] {detail} | SHA256={fsha[:24]}",
            correlated_logs=soc_engine.correlate_recent_logs(source_ip=ff.get("upload_ip", ""), web_containers=self.cfg.get("web_containers")),
        )
        self._send_telegram(f"{msg}\n\n{sw.DIVIDER}\n{soc_engine.format_storyline_telegram_footer(rec)}")

    def _loop_lateral_and_escape(self) -> None:
        self._snapshot_crontab_baseline()
        tick = 0
        while not self._stop.is_set():
            try:
                self._sweep_lateral_and_escape()
                if tick % 2 == 0:
                    self._check_crontab_self_defense()
                self.status["last_lateral_sweep"] = soc_engine.now_iso()
            except Exception:
                pass
            tick += 1
            self._stop.wait(15.0)

    def _snapshot_crontab_baseline(self) -> None:
        cron = monitor._run_cmd(["crontab", "-l"], timeout=5)
        if "run-security-watcher.sh" in cron:
            bp = soc_engine.BASE_DIR / ".crontab.baseline"
            try:
                bp.write_text(cron.rstrip() + "\n", encoding="utf-8")
                os.chmod(bp, 0o600)
            except OSError:
                pass

    def _check_crontab_self_defense(self) -> None:
        """Mutual Anti-Tamper: if malware wipes security crontab, auto-restore from baseline & alert!"""
        bp = soc_engine.BASE_DIR / ".crontab.baseline"
        if not bp.is_file():
            self._snapshot_crontab_baseline()
            return
        curr = monitor._run_cmd(["crontab", "-l"], timeout=5)
        if "run-security-watcher.sh" in curr:
            return
        if self._on_cooldown("anti_tamper_cron", seconds=300.0):
            return

        restored = False
        if self.cfg.get("auto_mitigate", True):
            try:
                res = subprocess.run(["crontab", str(bp)], capture_output=True, text=True, timeout=6, check=False)
                restored = res.returncode == 0
            except Exception:
                restored = False
        action = "CRONTAB AUTO-RESTORED ✅" if restored else "Gagal restore crontab otomatis — cek segera!"
        rec = soc_engine.record_incident(
            self.store,
            severity="CRITICAL",
            category="ANTI-TAMPER / SELF-DEFENSE",
            title="Self-Defense: Cron keamanan dihapus & dipulihkan otomatis",
            mitigation_status=action,
            cmdline="crontab -l (run-security-watcher.sh hilang)",
            reason="Jadwal cron Guardian SOC hilang dari crontab (indikasi percobaan melumpuhkan proteksi).",
        )
        header = sw.soc_header("🛡️" if restored else "🆘", "CRITICAL · ANTI-TAMPER", "SELF-DEFENSE: CRON KEAMANAN DIHAPUS!", self.cfg["hostname"])
        self._send_telegram("\n".join(header + [f"🔍 Jadwal <code>run-security-watcher.sh</code> hilang dari crontab.", f"🛡️ <b>Tindakan:</b> {html.escape(action)}", "", sw.DIVIDER, soc_engine.format_storyline_telegram_footer(rec)]))

    def _sweep_lateral_and_escape(self) -> None:
        # 1. Internal port scan / pivoting sweep
        ss_out = monitor._run_cmd(["ss", "-tnpH"], timeout=5)
        for hit in detect_lateral_movement_from_ss(ss_out):
            key = f"lateral:{hit['pid']}:{hit['comm']}"
            if self._on_cooldown(key, seconds=300.0):
                continue
            cid = soc_engine.generate_case_id()
            bdir = soc_engine.INCIDENTS_DIR / cid
            vol, mitigation, cname, cip = soc_engine.freeze_collect_and_kill(
                hit["pid"],
                bdir,
                auto_mitigate=self.cfg.get("auto_mitigate", True),
                dry_run=False,
                isolate_container_net=True,
            )
            rec = soc_engine.record_incident(
                self.store,
                case_id=cid,
                bundle_dir=bdir,
                severity="CRITICAL",
                category="LATERAL MOVEMENT / INTERNAL SCAN",
                title=f"Lateral Movement: {hit['comm']} scan {hit['target_count']} target internal",
                mitigation_status=mitigation,
                source_ip=hit["local_ip"],
                dest_ip=hit["targets"][0] if hit["targets"] else "",
                container_name=cname,
                container_ip=cip,
                pid=hit["pid"],
                user_name=str(vol.get("user", "-")),
                cmdline=str(vol.get("cmdline", "-")),
                reason=hit["reason"],
                volatile_artifacts=vol,
                correlated_logs=soc_engine.correlate_recent_logs(container_name=cname),
            )
            header = sw.soc_header("🛡️", "CRITICAL · LATERAL MOVEMENT", "DETEKSI LATERAL MOVEMENT / PIVOTING!", self.cfg["hostname"])
            body = [
                f"<pre>Proses   : {html.escape(hit['comm'])} (PID {hit['pid']})\n"
                f"Sumber   : {html.escape(cname or 'Host OS')} ({html.escape(cip or hit['local_ip'])})\n"
                f"Target   : {hit['target_count']} IP internal (port {hit['sensitive_ports']})\n"
                f"Mitigasi : {html.escape(mitigation)}</pre>",
                "",
                f"💻 <b>Command:</b>\n<code>{html.escape(monitor.trunc(str(vol.get('cmdline', '-')), 220))}</code>",
                "",
                sw.DIVIDER,
                soc_engine.format_storyline_telegram_footer(rec),
            ]
            self._send_telegram("\n".join(header + body))

        # 2. Container escape attempt sweep (nsenter / raw docker.sock curl)
        for proc in sw.list_processes():
            args = proc.get("args", "")
            if any(p.search(args) for p in CONTAINER_ESCAPE_PATTERNS):
                key = f"escape:{proc['pid']}:{proc['comm']}"
                if self._on_cooldown(key, seconds=300.0):
                    continue
                cid = soc_engine.generate_case_id()
                bdir = soc_engine.INCIDENTS_DIR / cid
                vol, mitigation, cname, cip = soc_engine.freeze_collect_and_kill(
                    proc["pid"],
                    bdir,
                    auto_mitigate=self.cfg.get("auto_mitigate", True),
                    dry_run=False,
                    isolate_container_net=True,
                )
                rec = soc_engine.record_incident(
                    self.store,
                    case_id=cid,
                    bundle_dir=bdir,
                    severity="CRITICAL",
                    category="CONTAINER ESCAPE / SECRET HARVEST",
                    title=f"Percobaan Container Escape: {proc['comm']} (PID {proc['pid']})",
                    mitigation_status=mitigation,
                    container_name=cname,
                    container_ip=cip,
                    pid=proc["pid"],
                    user_name=proc.get("user", "-"),
                    cmdline=args,
                    reason="Terdeteksi teknik nsenter/unshare/docker.sock escape ke Host OS",
                    volatile_artifacts=vol,
                )
                header = sw.soc_header("🛡️", "CRITICAL · CONTAINER ESCAPE", "PERCOBAAN CONTAINER ESCAPE DIBLOKIR!", self.cfg["hostname"])
                self._send_telegram("\n".join(header + [f"💻 <code>{html.escape(monitor.trunc(soc_engine.redact_secrets(args), 220))}</code>", f"🛡️ <b>Mitigasi:</b> {html.escape(mitigation)}", "", soc_engine.format_storyline_telegram_footer(rec)]))

    def _loop_auditd(self) -> None:
        audit_log = Path("/var/log/audit/audit.log")
        offset = 0
        inode = None
        while not self._stop.is_set():
            if not (audit_log.is_file() and os.access(audit_log, os.R_OK)):
                self.status["auditd_active"] = False
                self._stop.wait(30.0)
                continue
            self.status["auditd_active"] = True
            try:
                st = audit_log.stat()
                if inode is None:
                    inode, offset = st.st_ino, st.st_size
                elif inode != st.st_ino or st.st_size < offset:
                    inode, offset = st.st_ino, 0
                if st.st_size > offset:
                    with open(audit_log, "r", encoding="utf-8", errors="replace") as fh:
                        fh.seek(offset)
                        lines = fh.readlines()
                        offset = fh.tell()
                    policies = sw.get_active_policies(self.store)
                    for line in lines:
                        cmd = parse_auditd_execve_line(line)
                        if not cmd:
                            continue
                        fake_proc = {"pid": "0", "ppid": "0", "user": "auditd", "comm": cmd.split()[0][:24], "args": cmd, "exe": ""}
                        pol_dec, pol_find = sw.match_process_policy(fake_proc, {}, policies, store=self.store)
                        if pol_dec == "BLOCK" and pol_find is not None:
                            finding = pol_find
                        elif pol_dec == "ALLOW":
                            continue
                        else:
                            finding = sw.classify_process(fake_proc, {})
                        if finding and not self._on_cooldown(f"auditd:{cmd[:80]}", seconds=120.0):
                            rec = soc_engine.record_incident(
                                self.store,
                                severity="CRITICAL",
                                category="KERNEL AUDITD HIT-AND-RUN",
                                title=f"[Kernel auditd] {finding['category']}",
                                mitigation_status="Terekam di Kernel auditd (Hit-and-Run)",
                                user_name="auditd",
                                cmdline=cmd,
                                reason=f"Tertangkap kernel auditd (<0.1 dtk): {finding['reason']}",
                            )
                            header = sw.soc_header("⚡", "CRITICAL · KERNEL AUDITD", "PERINTAH KILAT TERTANGKAP KERNEL!", self.cfg["hostname"])
                            self._send_telegram("\n".join(header + [f"💻 <code>{html.escape(monitor.trunc(soc_engine.redact_secrets(cmd), 240))}</code>", "", soc_engine.format_storyline_telegram_footer(rec)]))
            except OSError:
                pass
            self._stop.wait(3.0)

    def _loop_threat_intel(self) -> None:
        while not self._stop.is_set():
            try:
                stats = self.store.get_stats()
                if stats["threat_intel_iocs"] == 0 or stats["threat_intel_updated"] == "Belum sync":
                    soc_engine.refresh_threat_intel_feeds(self.store)
                    self.status["last_ti_sync"] = soc_engine.now_iso()
            except Exception:
                pass
            # Re-sync once every 24h
            if self._stop.wait(86400.0):
                break
            try:
                soc_engine.refresh_threat_intel_feeds(self.store)
                self.status["last_ti_sync"] = soc_engine.now_iso()
            except Exception:
                pass
