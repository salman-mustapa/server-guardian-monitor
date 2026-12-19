#!/usr/bin/env bash
# ==============================================================================
# Safe Fail2Ban + Telegram Auto-Ban Installer for mances-pc
# Run once: sudo bash /DATA/AppData/server-guardian-monitor/setup-fail2ban.sh
# ==============================================================================
set -euo pipefail

if [ "${EUID}" -ne 0 ]; then
  echo "Harap jalankan dengan sudo:"
  echo "  sudo bash $0"
  exit 1
fi

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TRUSTED_IGNOREIP="${FAIL2BAN_IGNOREIP:-127.0.0.1/8 ::1 100.64.0.0/10}"

echo "[1/4] Installing fail2ban..."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fail2ban

echo "[2/4] Writing Telegram notification action (/etc/fail2ban/action.d/telegram-guardian.conf)..."
cat > /etc/fail2ban/action.d/telegram-guardian.conf <<EOF
[Definition]
actionstart =
actionstop =
actioncheck =
actionban = /usr/bin/python3 ${DIR}/fail2ban-telegram-notify.py ban "<name>" "<ip>" "<failures>"
actionunban = /usr/bin/python3 ${DIR}/fail2ban-telegram-notify.py unban "<name>" "<ip>"
EOF

echo "[3/4] Writing Tailscale-safe /etc/fail2ban/jail.local..."
BAN_ACTION="iptables-multiport"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  BAN_ACTION="ufw"
fi
echo "  -> Detected firewall banaction: ${BAN_ACTION}"

cat > /etc/fail2ban/jail.local <<EOF
[DEFAULT]
# NEVER ban localhost or Tailscale CGNAT (100.64.0.0/10)
ignoreip = ${TRUSTED_IGNOREIP}

# Progressive ban: 1h first offense, escalates up to 24h for repeat attackers
bantime = 1h
bantime.increment = true
bantime.factor = 2
bantime.maxtime = 24h
findtime = 10m
maxretry = 5

banaction = ${BAN_ACTION}
action = %(action_)s
         telegram-guardian

[sshd]
enabled = true
port = ssh
backend = auto
logpath = /var/log/auth.log
maxretry = 5
findtime = 5m
bantime = 1h
EOF

echo "[4/4] Enabling and starting fail2ban..."
systemctl enable --now fail2ban
systemctl restart fail2ban
sleep 1
fail2ban-client status sshd

echo ""
echo "SELESAI! Fail2Ban aktif melindungi SSH (Tailscale 100.64.0.0/10 aman di whitelist) + auto-notif Telegram."
