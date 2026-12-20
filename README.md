# Guardian SOC & Server Monitor

Lightweight, zero-dependency (Python 3 stdlib + SQLite) **Active EDR, DFIR Storyline Console, Anti-Ransomware, Anti-Lateral Movement, and Server Guardian** built for Linux & Docker servers (~17 MiB RAM, **0 extra Docker containers**).

## Key Capabilities

### 1. Real-Time Kernel Defense & Anti-Ransomware (`soc_daemon.py`)
- **Kernel `inotify` (< 50 ms latency, 0% idle CPU):** Instantly catches and quarantines (`chmod 000`) dropped webshells, double-extension payloads (`.php.xlsx`), disguised executables/polyglots, and Node2Shell/PHP RCE droppers in `/tmp`, `/dev/shm`, `/var/tmp`, and `/var/www`.
- **Anti-Ransomware Canary Honeypot + Mass-Encrypt Burst Brake:** Watches hidden decoy files (`.00_aaa_guardian_canary.*`) and rapid ransomware extension bursts (`.locked`, `.enc`, `.crypt`, etc.) to trigger immediate `SIGSTOP → DFIR → SIGKILL` and single-container pause.
- **Anti-Lateral Movement & Container Escape Guard:** Detects internal network/port scanning (SSH, DBs, Redis, RouterOS API, Docker API) and container escape attempts (`nsenter`, `unshare`, raw `docker.sock` abuse).
- **Optional Kernel `auditd` Integration (`setup-auditd-soc.sh`):** Captures sub-second (`< 0.1 s`) hit-and-run AI commands that terminate before periodic polling.

### 2. Live DFIR (`SIGSTOP → Capture → SIGKILL`) & Storyline Engine (`soc_engine.py`)
- Freezes malicious processes in RAM (`SIGSTOP`) before termination so volatile evidence is preserved:
  - Full **Process Lineage Tree** (ancestry + children)
  - Binary path, **SHA-256 hash**, and automatic rescue of `(deleted)` / `memfd:` in-RAM binaries
  - Open file descriptors (`fd`), suspicious memory maps (`maps`), working directory (`cwd`), and active sockets
  - Correlated `±2 min` logs from Nginx, Docker, and kernel `auditd`
  - **MITRE ATT&CK** technique tagging (`T1059`, `T1486`, `T1021`, `T1505.003`, `T1071`, `T1562.001`, etc.)
- **Host Anti-Lockout Guarantee:** Containment operates strictly on the single offending non-protected Docker container (`docker pause`). Host networking, Tailscale, SSH, DNS, and core database/management containers are **never** locked down automatically.

### 3. Anti-Tamper Self-Defense (`security_watcher.py` + `soc_daemon.py` + `harden-self-defense.sh`)
- **Active Anti-Tamper Auto-Kill:** Immediately kills processes attempting `pkill guardian-soc`, `systemctl stop guardian-soc`, `crontab -r`, or `rm -rf server-guardian-monitor`.
- **Mutual Watchdog Auto-Resurrection:** Cron automatically resurrects `guardian-soc.service` if stopped; the real-time daemon automatically restores the security crontab from `.crontab.baseline` if wiped.
- **Self-FIM:** Continuously verifies SHA-256 integrity of Guardian SOC's own defense scripts and systemd unit.
- **Optional Kernel Immutable Lock:** `sudo bash harden-self-defense.sh lock` applies `chattr +i` to all core defense scripts (reversible via `unlock`).

### 4. Local Public Threat Intelligence (~31,000+ Active IOCs)
Auto-synced daily with zero API keys required (stored locally in SQLite WAL, `< 5 MB`):
- **IPs:** CINS Army Active Attackers, Proofpoint Emerging Threats Compromised IPs, Abuse.ch Feodo Tracker Botnet C2
- **CIDR Ranges:** Spamhaus DROP (1,700+ hijacked/botnet ranges covering millions of IPs)
- **Malicious Domains:** Abuse.ch URLhaus Online Malware Domains, Phishing Army Blocklist
- Plus cached GeoIP / ISP / ASN & Reverse DNS attribution.

### 5. Guardian SOC Light-Mode Web Console (`soc_web.py` + `soc_ui.html`)
- Pure Python 3 `ThreadingHTTPServer`, **PBKDF2-HMAC-SHA256** login auth, `HttpOnly`/`SameSite=Strict` signed cookies, CSRF protection, and login rate limiting.
- **Interactive Pannable & Draggable Storyline Correlation Graph** (expand/collapse nodes, click any node for data-by-data forensic inspection, open full-screen in a new tab).
- **Slide-Over Tabbed Inspector Sidebar** for Incidents, Live Container Logs, and Quarantine Previews.
- **Per-Page Live Search + Pagination (`5 / 10 / 25 / 50`)** across all tables.

### 6. Server Health, Encrypted Telegram Backups & Durable Alert Delivery (`monitor.py` + `backup_to_telegram.py`)
- Independent OR-logic alerts for CPU, RAM, Swap, Disk, Docker health, and SSH brute-force/foreign login.
- **Zero Missed Alerts:** Automatic 3x Telegram retry with `429 retry_after` handling, HTML-to-plain fallback, and persistent local retry queue (`pending_alerts`).
- Nightly AES-256 encrypted, chunked offsite backup to Telegram.

---

## Quick Start

```bash
git clone https://github.com/salman-mustapa/server-guardian-monitor.git
cd server-guardian-monitor

# 1. Interactive setup (Telegram Bot Token, Chat ID, crons, baseline)
bash install.sh

# 2. Initialize Guardian SOC Web Login (credentials stored in .env chmod 600)
python3 soc_web.py --set-password 'YourStrongPasswordHere'

# 3. Start Guardian SOC Web + Real-Time Kernel Daemon (LAN/Tailscale port 8099)
python3 soc_web.py --with-daemon

# 4. (Optional) Enable kernel auditd (<0.1s hit-and-run command capture)
sudo bash setup-auditd-soc.sh

# 5. (Optional) Lock core defense scripts with chattr +i (Anti-Tamper)
sudo bash harden-self-defense.sh lock
```

## Verification & Tests

```bash
python3 -m unittest discover -s . -p 'test_*.py' -v
```

## Security & Privacy
- Never commit `.env`, `soc_incidents.db`, `incidents/`, `quarantine/`, `.soc-initial-login`, or `.crontab.baseline` (all excluded in `.gitignore`).
- Bind/access the Web SOC console on trusted LAN or Tailscale mesh networks only.

## License
MIT License — see [LICENSE](LICENSE).
