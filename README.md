# Guardian SOC & Server Monitor

A lightweight, zero-dependency (**Python 3 stdlib + SQLite**) **Active EDR, DFIR Storyline Console, Anti-Ransomware, Anti-Lateral Movement, and Server Guardian** for Linux & Docker servers.

Designed to run on resource-constrained hosts (**~18 MiB RAM**, **0 extra Docker containers**) while providing enterprise-style visibility, automated containment, multi-layer payload de-obfuscation, and self-defense anti-tamper protection.

---

## System Architecture

```mermaid
flowchart TB
    subgraph L1["1. Detection Sensors (Host & Docker)"]
        IN["Kernel inotify (< 50 ms)\n/tmp, /dev/shm, /var/www"]
        CAN["Anti-Ransomware Canary\nHidden Decoy + Burst Brake"]
        LAT["Lateral Movement & Escape\nInternal Port Scan / nsenter"]
        AUD["Kernel auditd (< 0.1 s)\nHit-and-Run execve Recorder"]
        CRON["1-Min Security & Health Cron\nProcess, C2, Web, Docker, FIM, SSH"]
    end

    subgraph L2["2. DFIR & Intelligence Engine (soc_engine.py)"]
        DEOBF["Multi-Layer De-Obfuscator\nBase64/Gzip/Hex/Octal/Unicode/ROT13"]
        DFIR["Freeze-Before-Kill Pipeline\nSIGSTOP -> /proc RAM Capture -> SIGKILL"]
        TI["Local Threat Intel (31k+ IOCs)\nSpamhaus, CINS, ET, Feodo, URLhaus, PhishingArmy"]
        SAFE["Host Anti-Lockout Guard\nSingle-Container Pause Only (Host Never Locked)"]
    end

    subgraph L3["3. Local Evidence Store"]
        DB[("SQLite WAL\nsoc_incidents.db")]
        CASE["Forensic Bundles\nincidents/CASE-xxx/"]
        QUAR["Quarantine Vault\nchmod 000 + manifest.jsonl"]
    end

    subgraph L4["4. Analyst Console & Notifications"]
        WEB["Guardian SOC Web UI (:8099)\nLight Mode, Draggable Storyline Graph, Safe ZIP"]
        TG["Telegram SOC Alerts\n3x Retry + Pending Queue + Nightly AES-256 Backup"]
    end

    IN --> DFIR
    CAN --> DFIR
    LAT --> DFIR
    AUD --> DEOBF
    CRON --> DEOBF
    DEOBF --> DFIR
    DFIR --> TI
    DFIR --> SAFE
    DFIR --> DB
    DFIR --> CASE
    IN --> QUAR
    DB --> WEB
    CASE --> WEB
    QUAR --> WEB
    DFIR --> TG
```

---

## How Incident Response Works (`SIGSTOP → DFIR → SIGKILL`)

Instead of blindly killing a malicious process and losing volatile RAM evidence, Guardian SOC follows a live DFIR sequence:

```mermaid
sequenceDiagram
    participant Attacker as Malicious Process / Malware
    participant Sensor as Kernel inotify / Watcher
    participant Engine as Guardian DFIR Engine
    participant Store as SQLite & Evidence Vault
    participant Analyst as Web SOC & Telegram

    Attacker->>Sensor: Triggers RCE, Dropper, C2, Canary, or Lateral Scan
    Sensor->>Engine: Alert PID + Context (< 50 ms on inotify)
    Engine->>Attacker: 1. SIGSTOP (Freeze process in RAM immediately)
    Engine->>Attacker: 2. Capture /proc/<pid> (Tree, SHA-256, Deleted Binary, FDs, Maps, Sockets)
    Engine->>Engine: 3. Multi-Layer De-Obfuscate + Threat Intel & GeoIP Lookup
    Engine->>Attacker: 4. SIGKILL (+ Safe Single-Container Pause if containerized)
    Note over Engine: Host network, Tailscale, SSH & core DBs are NEVER locked down
    Engine->>Store: 5. Save Storyline Case (JSON + Markdown + Rescued Binary)
    Engine->>Analyst: 6. Push Storyline Alert to Telegram + Interactive Graph in Web UI
```

---

## Anti-Tamper Self-Defense Flow

To stop ransomware or attackers from disabling security before attacking applications, Guardian SOC uses a 4-layer mutual self-defense architecture:

```mermaid
flowchart LR
    CRON["security_watcher.py\n(1-min Cron)"] -- "Checks & Auto-Resurrects\nguardian-soc.service" --> SVC["guardian-soc.service\n(Real-Time Daemon + Web)"]
    SVC -- "Checks & Auto-Restores\n.crontab.baseline (30s)" --> CRON
    AT["Anti-Tamper Killer\n(T1562.001)"] -- "Auto-Kills pkill / stop /\ncrontab -r / rm -rf" --> CRON
    FIM["Self-FIM SHA-256\n+ Optional chattr +i"] -- "Protects Core Scripts\n& Service Unit" --> SVC
```

---

## Key Features

| Module | What It Protects Against | Automated Action |
| :--- | :--- | :--- |
| **Real-Time `inotify` (`< 50 ms`)** | Webshells, double extensions (`.php.xlsx`), polyglots, `.exe`/`.ps1`/`.bat` droppers in `/tmp`, `/dev/shm`, `/var/www` | Instant `chmod 000` quarantine + Storyline Case + Telegram alert |
| **Anti-Ransomware Canary + Burst Brake** | File encryption touching hidden `.00_aaa_guardian_canary.*` decoys or rapid `.locked`/`.enc`/`.crypt` bursts | `SIGSTOP → DFIR → SIGKILL` + single-container pause + auto-restore canary |
| **Multi-Layer Payload De-Obfuscator** | Stacked AI/attacker evasion across Bash, PHP, Node.js, Python, Java, & PowerShell | Recursively decodes & extracts defanged URLs, IPs, domains, MITRE tags, and Risk Score (`0–100`) |
| **Anti-Lateral Movement & Escape** | Internal port scanning (SSH, DBs, Redis, RouterOS, Docker API) & `nsenter` / `docker.sock` escape | `SIGSTOP → DFIR → SIGKILL` + reversible single-container pause |
| **Container Lifecycle Watch** | Rogue containers (`xmrig`, privileged, sensitive mounts) AND container stop/removal tracking | Auto-pauses high-risk containers; sends both **Started** and **Resolved/Removed** notifications |
| **Anti-Tamper Self-Defense** | Malware killing `guardian-soc`, wiping crontab, or altering defense scripts | Auto-kills tamper commands, resurrects service/crontab, Self-FIM + optional `chattr +i` lock |
| **Local Public Threat Intel (31k+ IOCs)** | Known botnet C2s, active scanners, malware & phishing domains | Offline `< 2 ms` SQLite lookup + cached GeoIP/ISP + daily auto-sync |
| **Guardian SOC Web Console (`:8099`)** | Need for fast human investigation without CLI digging | Light-mode UI (`Plus Jakarta Sans`), draggable Storyline Graph, live search, pagination (`5/10/25/50`), Verdict Triage (`True Positive` → **Blocklist**, `False Positive` → **Exclusions**), live Mitigate actions, sidebar container logs, safe password-ZIP sample export (`pw: infected`) |
| **Verdict & Policy Engine (`BLOCK` / `ALLOW`)** | Separate real threats from legitimate services without weakening security | Server-enforced Verdict triage: **True Positive** adds SHA-256 / IP / Domain / Command / Image to active **Local Blocklist** (auto-kill/quarantine/pause + Threat Intel sync); **False Positive** adds narrow **Exclusions** (port/container/SHA-256/path) with anti-lockout & anti-overbroad guardrails |
| **Docker Port Attribution & Watchdog Isolation** | Newly opened container ports previously appeared as `unknown (PID -)` | Automatically maps `docker-proxy` listeners via `docker ps` to exact container name, Docker IP & image; per-module error isolation prevents alert loops |
| **Host Monitoring & Encrypted Backup** | CPU/RAM/Swap/Disk spikes, SSH brute-force, container crashes, data loss | Independent OR-logic Telegram alerts (3x retry + offline queue) & nightly AES-256 Telegram backup |

---

## Supported Obfuscation & Threat Detection Matrix (Linux-First)

Guardian SOC is built **natively for Linux & Docker servers**, and also dissects web-layer and cross-platform payloads caught in web/API logs or the Payload Analyzer:

### 1. Linux & Docker Native Coverage (Primary)
- **Bash & Shell Evasion:** `$IFS` / `${IFS}`, brace expansion without spaces (`{curl,-fsSL,http://...}`), quote-splitting (`c''url`, `w""get`), backslash char-splitting (`c\u\r\l`), wildcard path evasion (`/???/c?t /???/p?ss??`), Bash Octal (`$'\143\165\162\154'`), Hex (`\xHH`, `xxd -r -p`), Reversed Base64 (`rev | base64 -d | bash`), and double URL-encoding.
- **Linux Fileless & In-Memory Execution:** `memfd_create` / `/proc/self/fd/*`, process substitution (`bash <(curl ...)`, `source <(wget ...)`), `eval "$(curl ...)"`, `curl | bash`, and binaries executed out of `/tmp`, `/dev/shm`, `/var/tmp`, or `(deleted)` RAM binaries.
- **Linux Reverse Shells & Tunneling:** `/dev/tcp`, `nc -e`, `mkfifo`, `socat`, Python/Perl/PHP sockets, **Encrypted OpenSSL TLS Reverse Shells (`openssl s_client`)**, and reverse C2 proxies (`chisel`, `frpc`, `ssh -R/-D`).
- **Linux Privilege Escalation, Persistence & Anti-Forensics:** `LD_PRELOAD` (`/etc/ld.so.preload`), SUID backdoors (`chmod u+s` / `4755`), kernel modules (`insmod`), `authorized_keys`, `crontab`, `systemd`, log wiping (`> /var/log/auth.log`, `history -c`, `unset HISTFILE`), firewall disabling (`ufw disable`, `iptables -F`), and process memory dumping (`gcore`, `/proc/*/mem`, `/proc/*/environ`).
- **Container & Cloud Defense:** Docker container escape (`nsenter`, `unshare`, raw `docker.sock`), internal lateral port scanning, and cloud metadata SSRF (`169.254.169.254`).

### 2. Web & Application-Layer Coverage (PHP, Node.js/Next.js, Python, Java)
- **Modern Web RCE:** React2Shell / Next.js RSC (`next-action`), Node2Shell (`child_process`, `__proto__`, `constructor.prototype`, `vm.runInThisContext`), Log4Shell (`${jndi:}`), SQLi, Path Traversal, and `/actuator/heapdump` / `/debug/pprof/heap`.
- **Webshell & Script Encodings:** PHP `eval(gzinflate(base64_decode(...)))`, `str_rot13`, `hex2bin`, PHP dot-concatenation (`'ev'.'al'`), JS `\uXXXX` Unicode escapes & `String.fromCharCode(...)`, `Buffer.from(..., 'base64')`, and Python `zlib.decompress` / `bytes.fromhex` / `chr()`.

### 3. Cross-Platform / Windows Payload Analysis (Bonus)
- Also decodes Windows/PowerShell payloads often seen in web RCE probes or mixed-environment investigations: PowerShell `-EncodedCommand` (UTF-16LE), `FromBase64String`, `-f` format operator, backtick (`` ` ``) & CMD caret (`^`), `AmsiUtils` bypass, `Add-Type` C# in-memory loaders, and DNS exfiltration (`nslookup ... <c2-ip>`).

---

## Threat Intelligence Feeds (100% Free & Public)

Synced automatically every 24 hours with zero API keys required (~4.4 MB SQLite):

| Feed Source | Indicator Type | Coverage |
| :--- | :--- | :--- |
| **CINS Army (`ci-badguys.txt`)** | IP | ~15,000 active scanner & brute-force attacker IPs |
| **Spamhaus DROP (`drop.txt`)** | CIDR | ~1,760 hijacked/botnet CIDR blocks (covering millions of IPs) |
| **Proofpoint Emerging Threats** | IP | ~1,800 active compromised attacker IPs |
| **Abuse.ch Feodo Tracker** | IP | Active botnet C2 server IPs |
| **Abuse.ch URLhaus (Mirror)** | Domain | ~2,500 active online malware-distribution domains |
| **Phishing Army Blocklist** | Domain | ~10,000 active phishing & credential-harvesting domains |

---

## Project Structure

```text
server-guardian-monitor/
├── soc_engine.py             # SQLite WAL store, SIGSTOP->DFIR->SIGKILL, multi-layer de-obfuscator, Threat Intel, Safe ZIP
├── soc_daemon.py             # Real-time kernel inotify (<50ms), Anti-Ransomware Canary, Lateral Guard, Crontab Watchdog, auditd tailer
├── soc_web.py                # Login-protected HTTP server (:8099), REST APIs, Safe Evidence ZIP export, Container Logs API
├── soc_ui.html               # Light-mode SOC console (Plus Jakarta Sans, draggable Storyline Graph, pagination, live search)
├── security_watcher.py       # 1-min active defense scanner (Processes, C2, Web Attacks, Docker Lifecycle, Privesc, Self-FIM, Watchdog)
├── monitor.py                # Resource (CPU/RAM/Swap/Disk), Docker health, SSH security & resilient Telegram delivery (3x retry)
├── backup_to_telegram.py     # AES-256 encrypted, chunked offsite backup to Telegram
├── install.sh                # Interactive 1-command installer
├── setup-auditd-soc.sh       # Optional ultra-lightweight kernel auditd setup (30 MB log cap)
├── harden-self-defense.sh    # Optional reversible chattr +i immutable lock for core defense scripts
├── setup-fail2ban.sh         # Optional Fail2Ban SSH/Nginx hardening helper
└── test_*.py                 # 41 automated unit & integration tests
```

---

## Complete Production Setup Guide

### Step 1 — Clone & Initial Configuration
```bash
git clone https://github.com/salman-mustapa/server-guardian-monitor.git
cd server-guardian-monitor

# Interactive setup: Telegram Bot Token, Chat ID, cron jobs & clean FIM baseline
bash install.sh

# Set Guardian SOC Web login password (stored as PBKDF2-SHA256 hash in .env chmod 600)
python3 soc_web.py --set-password 'YourStrongPasswordHere'
```

### Step 2 — Run Persistent Service (`systemd --user` with Hard RAM/CPU Limits)
```bash
# Allow user services to run persistently across reboots & logouts
sudo loginctl enable-linger "$USER"

mkdir -p ~/.config/systemd/user
cat <<EOF > ~/.config/systemd/user/guardian-soc.service
[Unit]
Description=Guardian SOC Web Console & Real-Time Kernel Defense Daemon
After=network-online.target

[Service]
Type=simple
WorkingDirectory=$(pwd)
ExecStart=/usr/bin/python3 $(pwd)/soc_web.py --with-daemon
Restart=always
RestartSec=5
MemoryMax=180M
CPUQuota=35%
StandardOutput=append:$(pwd)/guardian-soc.log
StandardError=append:$(pwd)/guardian-soc.log

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now guardian-soc.service
systemctl --user status guardian-soc.service --no-pager
```
> **Note on Cron Watchdog:** `run-security-watcher.sh` automatically exports `XDG_RUNTIME_DIR="/run/user/$(id -u)"` and `DBUS_SESSION_BUS_ADDRESS` so `systemctl --user` works reliably inside cron without false alarms, backed by a direct `http://127.0.0.1:8099/health` check.

### Step 3 — Enable Kernel `auditd` (`< 0.1 s` Hit-and-Run Command Capture)
```bash
sudo bash setup-auditd-soc.sh
systemctl --user restart guardian-soc.service
```
This installs `auditd`, caps audit logs safely at **30 MB** (5 × 6 MB rotation), loads targeted low-noise rules (`guardian_exec`, `guardian_shadow`, `guardian_docker`), and grants `adm` read access so Guardian SOC tails `/var/log/audit/audit.log` without running as root.

### Step 4 — Lock Core Defense Files Against Tampering (`chattr +i`)
```bash
# 1. Sync clean Self-FIM baseline first
python3 security_watcher.py --init-baseline

# 2. Apply kernel immutable (+i) lock on all core defense scripts & service unit
sudo bash harden-self-defense.sh lock

# Verify immutable status (+i flag)
bash harden-self-defense.sh status
```
> **Upgrading / `git pull` later:** Because core scripts are locked immutable (`+i`), always unlock first, pull updates, re-sync baseline, and re-lock:
> ```bash
> sudo bash harden-self-defense.sh unlock
> git pull origin main
> python3 security_watcher.py --init-baseline
> sudo bash harden-self-defense.sh lock
> systemctl --user restart guardian-soc.service
> ```

### Safe Malware Sample Export (DFIR Standard)
Quarantined files (`chmod 000`) and rescued RAM binaries can be downloaded safely from the Web UI as a **password-protected ZIP (`password: infected`)** containing:
1. `<filename>.sample.disabled` *(renamed to prevent accidental execution)*
2. `evidence_manifest.json` *(SHA-256, original path, detection reason, timestamp)*
3. `README-ANALYST.txt` *(sandbox analysis notice)*

The original file on the server stays strictly `chmod 000` at all times.

---

## Running Tests

```bash
python3 -m unittest discover -s . -p 'test_*.py' -v
```

## Security & Host Anti-Lockout Guarantee
- **Never Locks Out Your Server:** Automated containment ONLY pauses a single non-protected offending Docker container (`docker pause`, reversible via UI or `docker unpause`). Host networking, Tailscale, SSH, DNS, and core database/management containers are never blocked.
- **Zero Secret Leakage:** `.env`, `soc_incidents.db`, `incidents/`, `quarantine/`, `.soc-initial-login`, and `.crontab.baseline` are excluded via `.gitignore` and stored with `chmod 600`/`700`.
- **Network Exposure:** Access the Web SOC console (`:8099`) strictly over trusted LAN or Tailscale mesh — do not expose it directly to the public internet.

## License
MIT License — see [LICENSE](LICENSE).
