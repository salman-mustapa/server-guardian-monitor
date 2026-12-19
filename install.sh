#!/usr/bin/env bash
# ==============================================================================
# Server Guardian — 1-Click Interactive Purple-Team Security & Monitoring Setup
# ==============================================================================
# Portable installer for ANY Ubuntu / Debian Linux server (VPS, Home Server,
# Dedicated, Raspberry Pi, etc.). Zero AI dependency — 100% standalone via cron.
#
# Usage on any new server:
#   bash install.sh
#
# What it configures interactively:
#   1. Resource Monitor (CPU/RAM/Swap/Disk >= threshold% + root-cause diagnosis)
#   2. Docker Health Monitor (unhealthy / restarting container alerts)
#   3. SSH Security (Brute-Force >5/min, CRITICAL login after fail, Foreign IP)
#   4. Active SOC Security Watcher & Auto-Mitigation:
#        - AUTO-KILL: Reverse shells, crypto-miners, obfuscated download-exec
#          stagers, DNS exfiltration, /tmp|/dev/shm|memfd binaries
#        - AUTO-PAUSE: Compromised/rogue high-risk Docker containers
#        - AUTO-QUARANTINE: Double-ext (.php.xlsx), .exe/.bat/.asp/.ps1,
#          polyglot magic-byte PHP/EXE/ELF, webshell & Node2Shell signatures
#        - DETECT: Web SQLi/RCE/React2Shell logs, Sudo PrivEsc, FIM persistence
#   5. Fail2Ban SSH Auto-Ban (Tailscale-safe whitelist + Telegram ban alerts)
#   6. @reboot notification + Healthchecks.io heartbeat + Weekly Digest
#   7. Optional Encrypted AES-256 Offsite Backup to Telegram
#   8. Automated Red/Blue/Purple-Team verification + Live Telegram test!
# ==============================================================================
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${DIR}/.env"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${CYAN}${BOLD}"
echo "=================================================================="
echo "   🛡️  SERVER GUARDIAN — 1-CLICK INTERACTIVE SECURITY SETUP"
echo "   Purple-Team Monitoring, Auto-Mitigation & Telegram Alerts"
echo "=================================================================="
echo -e "${NC}"
echo "Install directory : ${DIR}"
echo "Target user       : $(whoami) | Hostname: $(hostname)"
echo ""

# ------------------------------------------------------------------------------
# 1. Prerequisite Check
# ------------------------------------------------------------------------------
echo -e "${BOLD}[1/6] Checking system prerequisites...${NC}"
MISSING=()
for bin in python3 curl openssl crontab flock; do
  if ! command -v "${bin}" >/dev/null 2>&1; then
    MISSING+=("${bin}")
  fi
done
if [ "${#MISSING[@]}" -gt 0 ]; then
  echo -e "${YELLOW}Missing tools: ${MISSING[*]}${NC}"
  if command -v apt-get >/dev/null 2>&1; then
    read -r -p "Install missing packages automatically via sudo apt-get? [Y/n]: " INSTALL_DEPS
    INSTALL_DEPS="${INSTALL_DEPS:-Y}"
    if [[ "${INSTALL_DEPS}" =~ ^[Yy]$ ]]; then
      sudo apt-get update -qq
      sudo apt-get install -y -qq python3 curl openssl cron util-linux
    else
      echo -e "${RED}Aborted: required tools missing.${NC}"
      exit 1
    fi
  else
    echo -e "${RED}Please install: ${MISSING[*]} and re-run.${NC}"
    exit 1
  fi
fi
echo -e "${GREEN}  ✓ python3, curl, openssl, crontab, flock ready.${NC}"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  echo -e "${GREEN}  ✓ Docker detected & accessible.${NC}"
  HAS_DOCKER=1
else
  echo -e "${YELLOW}  ! Docker not detected/accessible (host-only monitoring still works 100%).${NC}"
  HAS_DOCKER=0
fi

# ------------------------------------------------------------------------------
# 2. Interactive Configuration Prompts (with smart defaults)
# ------------------------------------------------------------------------------
echo ""
echo -e "${BOLD}[2/6] Interactive Configuration (tekan Enter untuk pakai default):${NC}"

# Pre-load existing .env values if re-running
EXIST_TOKEN=""
EXIST_CHAT=""
EXIST_SERVER="$(hostname)"
EXIST_HC=""
EXIST_TRUSTED="100.64.0.0/10,127.0.0.0/8,::1/128"
if [ -f "${ENV_FILE}" ]; then
  echo -e "${YELLOW}  (File .env sudah ada — nilai lama dipakai sebagai default jika tekan Enter)${NC}"
  EXIST_TOKEN="$(grep '^TELEGRAM_BOT_TOKEN=' "${ENV_FILE}" | cut -d= -f2- || true)"
  EXIST_CHAT="$(grep '^TELEGRAM_CHAT_ID=' "${ENV_FILE}" | cut -d= -f2- || true)"
  EXIST_SERVER="$(grep '^SERVER_NAME=' "${ENV_FILE}" | cut -d= -f2- || hostname)"
  EXIST_HC="$(grep '^HEALTHCHECKS_PING_URL=' "${ENV_FILE}" | cut -d= -f2- || true)"
  EXIST_TRUSTED="$(grep '^TRUSTED_SSH_CIDRS=' "${ENV_FILE}" | cut -d= -f2- || echo "${EXIST_TRUSTED}")"
fi

read -r -p "  1) Nama Server [${EXIST_SERVER}]: " INPUT_SERVER
SERVER_NAME="${INPUT_SERVER:-${EXIST_SERVER}}"

while true; do
  if [ -n "${EXIST_TOKEN}" ]; then
    read -r -s -p "  2) Telegram Bot Token dari @BotFather [tersimpan, Enter=tetap]: " INPUT_TOKEN
    echo ""
    BOT_TOKEN="${INPUT_TOKEN:-${EXIST_TOKEN}}"
  else
    read -r -s -p "  2) Telegram Bot Token dari @BotFather (input tersembunyi): " BOT_TOKEN
    echo ""
  fi
  if [ -z "${BOT_TOKEN}" ]; then
    echo -e "${RED}     Token tidak boleh kosong! Buat di @BotFather lalu paste di sini.${NC}"
    continue
  fi
  # Validate bot token live via Telegram getMe (without exposing token in ps)
  BOT_USER="$(printf 'url = "https://api.telegram.org/bot%s/getMe"\n' "${BOT_TOKEN}" \
    | curl -sS --max-time 10 -K - \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["result"]["username"] if d.get("ok") else "")' 2>/dev/null || true)"
  if [ -n "${BOT_USER}" ]; then
    echo -e "${GREEN}     ✓ Bot terverifikasi: @${BOT_USER}${NC}"
    break
  else
    echo -e "${YELLOW}     ! Tidak bisa memverifikasi token ke api.telegram.org (cek token/internet).${NC}"
    read -r -p "     Tetap lanjut pakai token ini? [y/N]: " FORCE_TOK
    if [[ "${FORCE_TOK}" =~ ^[Yy]$ ]]; then
      break
    fi
  fi
done

while true; do
  read -r -p "  3) Telegram Chat ID tujuan (cek via @userinfobot) [${EXIST_CHAT}]: " INPUT_CHAT
  CHAT_ID="${INPUT_CHAT:-${EXIST_CHAT}}"
  if [[ "${CHAT_ID}" =~ ^-?[0-9]+$ ]]; then
    break
  fi
  echo -e "${RED}     Chat ID harus berupa angka (bisa dicek via @userinfobot).${NC}"
done

read -r -p "  4) Batas Alert Resource CPU/RAM/Swap/Disk (%) [90]: " THRESH
THRESH="${THRESH:-90}"

read -r -p "  5) IP/CIDR SSH Terpercaya (Tailscale/LAN, pisah koma) [${EXIST_TRUSTED}]: " INPUT_TRUSTED
TRUSTED_CIDRS="${INPUT_TRUSTED:-${EXIST_TRUSTED}}"

read -r -p "  6) Aktifkan Auto-Mitigasi (Auto-Kill revshell/miner/dropper + Auto-Karantina webshell + Auto-Pause container)? [Y/n]: " AUTO_MIT_IN
AUTO_MIT_IN="${AUTO_MIT_IN:-Y}"
if [[ "${AUTO_MIT_IN}" =~ ^[Yy]$ ]]; then
  AUTO_MITIGATE="true"
else
  AUTO_MITIGATE="false"
fi

# Auto-detect web directories to watch
DEFAULT_WATCH="/tmp,/dev/shm,/var/tmp"
for candidate in /var/www /srv/www; do
  if [ -d "${candidate}" ]; then
    DEFAULT_WATCH="${candidate},${DEFAULT_WATCH}"
  fi
done
read -r -p "  7) Folder pantauan Webshell/Backdoor [${DEFAULT_WATCH}]: " INPUT_WATCH
WATCH_DIRS="${INPUT_WATCH:-${DEFAULT_WATCH}}"

read -r -p "  8) Healthchecks.io Ping URL (opsional, Enter=lewati) [${EXIST_HC}]: " INPUT_HC
HC_URL="${INPUT_HC:-${EXIST_HC}}"

read -r -p "  9) Pasang Fail2Ban Auto-Ban SSH + Notif Telegram (butuh sudo)? [Y/n]: " INSTALL_F2B
INSTALL_F2B="${INSTALL_F2B:-Y}"

read -r -p " 10) Aktifkan Auto-Backup Harian (Lokal 8->1 + Enkripsi AES-256 & Upload Telegram)? [Y/n]: " ENABLE_BKP
ENABLE_BKP="${ENABLE_BKP:-Y}"

# ------------------------------------------------------------------------------
# 3. Write Secure .env (chmod 600) & Permissions
# ------------------------------------------------------------------------------
echo ""
echo -e "${BOLD}[3/6] Menulis konfigurasi aman (.env chmod 600)...${NC}"

BACKUP_KEY=""
if [ -f "${ENV_FILE}" ]; then
  BACKUP_KEY="$(grep '^BACKUP_ENCRYPTION_KEY=' "${ENV_FILE}" | cut -d= -f2- || true)"
fi
if [[ "${ENABLE_BKP}" =~ ^[Yy]$ ]] && [ -z "${BACKUP_KEY}" ]; then
  BACKUP_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
fi

umask 077
cat > "${ENV_FILE}" <<EOF
# Server Guardian Configuration (chmod 600 — generated $(date -Is))
TELEGRAM_BOT_TOKEN=${BOT_TOKEN}
TELEGRAM_CHAT_ID=${CHAT_ID}
SERVER_NAME=${SERVER_NAME}

# Independent OR Resource Thresholds (%)
CPU_THRESHOLD=${THRESH}
RAM_THRESHOLD=${THRESH}
SWAP_THRESHOLD=${THRESH}
DISK_THRESHOLD=${THRESH}
RECOVERY_THRESHOLD=80
RESOURCE_COOLDOWN_MINUTES=15

# SSH Brute-Force & Foreign Login Detection
BRUTEFORCE_MAX_FAILS=5
BRUTEFORCE_WINDOW_SECONDS=60
BRUTEFORCE_COOLDOWN_MINUTES=10
SUCCESS_AFTER_FAIL_WINDOW_SECONDS=900
ALERT_FOREIGN_SSH_LOGIN=true
TRUSTED_SSH_CIDRS=${TRUSTED_CIDRS}
AUTH_LOG_PATH=/var/log/auth.log

# External Heartbeat (Healthchecks.io)
HEALTHCHECKS_PING_URL=${HC_URL}

# Active SOC Security Watcher & Auto-Mitigation
SECURITY_AUTO_MITIGATE=${AUTO_MITIGATE}
SECURITY_WATCH_DIRS=${WATCH_DIRS}
SECURITY_WEB_CONTAINERS=nginx

# Backup Monitor & Offsite Encrypted Telegram Backup
BACKUP_MAX_AGE_HOURS=26
BACKUP_ENCRYPTION_KEY=${BACKUP_KEY}
TELEGRAM_BACKUP_CHAT_ID=${CHAT_ID}
TELEGRAM_SPLIT_MB=45
EOF
chmod 600 "${ENV_FILE}"

chmod 700 "${DIR}"/*.py "${DIR}"/*.sh 2>/dev/null || true
echo -e "${GREEN}  ✓ .env tersimpan aman (chmod 600).${NC}"

# ------------------------------------------------------------------------------
# 4. Install Cron Jobs (Idempotent — Preserves Existing User Cron Jobs)
# ------------------------------------------------------------------------------
echo ""
echo -e "${BOLD}[4/6] Mendaftarkan jadwal otomatis (cron)...${NC}"
TMP_CRON="$(mktemp)"
(crontab -l 2>/dev/null || true) \
  | grep -v "${DIR}/run.sh" \
  | grep -v "${DIR}/on-reboot.sh" \
  | grep -v "${DIR}/run-weekly.sh" \
  | grep -v "${DIR}/run-security-watcher.sh" \
  | grep -v "${DIR}/local_backup.sh" \
  | grep -v "${DIR}/run-backup-check.sh" \
  | grep -v "${DIR}/run-backup-upload.sh" > "${TMP_CRON}" || true

{
  echo "* * * * * ${DIR}/run.sh"
  echo "@reboot ${DIR}/on-reboot.sh"
  echo "0 8 * * 1 ${DIR}/run-weekly.sh"
  echo "* * * * * ${DIR}/run-security-watcher.sh fast"
  echo "*/15 * * * * ${DIR}/run-security-watcher.sh files"
  if [[ "${ENABLE_BKP}" =~ ^[Yy]$ ]]; then
    echo "0 3 * * * ${DIR}/local_backup.sh"
    echo "45 3 * * * ${DIR}/run-backup-upload.sh"
    echo "0 4 * * * ${DIR}/run-backup-check.sh"
  fi
} >> "${TMP_CRON}"

crontab "${TMP_CRON}"
rm -f "${TMP_CRON}"
echo -e "${GREEN}  ✓ Cron otomatis terdaftar (resource/SSH 1m, SOC watcher 1m/15m, @reboot, weekly digest).${NC}"

# ------------------------------------------------------------------------------
# 5. Optional Fail2Ban Auto-Ban Installation
# ------------------------------------------------------------------------------
if [[ "${INSTALL_F2B}" =~ ^[Yy]$ ]]; then
  echo ""
  echo -e "${BOLD}[5/6] Memasang Fail2Ban SSH Auto-Ban + Telegram hook...${NC}"
  IGNORE_SPACE="${TRUSTED_CIDRS//,/ }"
  if [ "${EUID}" -eq 0 ]; then
    FAIL2BAN_IGNOREIP="${IGNORE_SPACE}" bash "${DIR}/setup-fail2ban.sh"
  else
    sudo FAIL2BAN_IGNOREIP="${IGNORE_SPACE}" bash "${DIR}/setup-fail2ban.sh"
  fi
else
  echo ""
  echo -e "${YELLOW}[5/6] Fail2Ban dilewati (bisa dipasang kapan saja: sudo bash ${DIR}/setup-fail2ban.sh).${NC}"
fi

# ------------------------------------------------------------------------------
# 6. Baseline, Red/Blue/Purple-Team Self-Tests & Live Telegram Verification
# ------------------------------------------------------------------------------
echo ""
echo -e "${BOLD}[6/6] Inisialisasi baseline & menjalankan pengujian Red/Blue/Purple Team...${NC}"
python3 "${DIR}/security_watcher.py" --init-baseline
python3 "${DIR}/monitor.py" --status

echo ""
echo "Running automated unit tests (Red/Blue/Purple Team verification)..."
python3 -m unittest discover -s "${DIR}" -v

echo ""
echo "Mengirim pesan tes koneksi live ke Telegram (Chat ID: ${CHAT_ID})..."
if python3 "${DIR}/monitor.py" --test-telegram; then
  echo -e "${GREEN}  ✓ Pesan tes Telegram BERHASIL terkirim! Cek HP/Telegram Anda.${NC}"
else
  echo -e "${RED}  ✗ Gagal kirim tes Telegram — pastikan Anda sudah klik /start di bot Telegram Anda.${NC}"
fi

read -r -p "Kirim juga 3 simulasi alert SOC (Reverse Shell, Dropper, Webshell) ke Telegram untuk cek tampilan? [y/N]: " SEND_SIM
if [[ "${SEND_SIM}" =~ ^[Yy]$ ]]; then
  python3 "${DIR}/security_watcher.py" --simulate revshell --send
  sleep 1
  python3 "${DIR}/security_watcher.py" --simulate dropper --send
  sleep 1
  python3 "${DIR}/security_watcher.py" --simulate webshell --send
  echo -e "${GREEN}  ✓ 3 simulasi SOC terkirim ke Telegram!${NC}"
fi

echo ""
echo -e "${GREEN}${BOLD}=================================================================="
echo "  ✅ SERVER GUARDIAN SETUP SELESAI & AKTIF 24/7!"
echo "==================================================================${NC}"
echo "  Server      : ${SERVER_NAME}"
echo "  Telegram ID : ${CHAT_ID}"
echo "  Auto-Mitig  : ${AUTO_MITIGATE}"
if [[ "${ENABLE_BKP}" =~ ^[Yy]$ ]] && [ -n "${BACKUP_KEY}" ]; then
  echo ""
  echo -e "${YELLOW}${BOLD}  ⚠️ SIMPAN PASSWORD DEKRIPSI BACKUP INI DI PASSWORD MANAGER OFFLINE:${NC}"
  echo "     ${BACKUP_KEY}"
fi
echo ""
echo "  Perintah berguna:"
echo "    python3 ${DIR}/monitor.py --status"
echo "    python3 ${DIR}/security_watcher.py --simulate all --send"
echo "    crontab -l"
echo ""
