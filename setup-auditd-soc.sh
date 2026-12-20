#!/usr/bin/env bash
# ==============================================================================
# Guardian SOC — Ultra-Lightweight Kernel auditd Setup (Ubuntu 24.04)
# Captures sub-second (< 0.1s) hit-and-run AI commands (execve) in temp/web dirs
# and sensitive file access without overloading RAM (~8 MB) or disk (30 MB cap).
#
# Run once: sudo bash /DATA/AppData/server-guardian-monitor/setup-auditd-soc.sh
# ==============================================================================
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Harap jalankan dengan sudo: sudo bash $0" >&2
  exit 1
fi

echo "[1/4] Installing auditd (lightweight kernel audit daemon)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq auditd audispd-plugins >/dev/null

echo "[2/4] Configuring low-overhead log caps (max 5 files x 6 MB = 30 MB) & adm read group..."
cp /etc/audit/auditd.conf /etc/audit/auditd.conf.bak.$(date +%Y%m%d_%H%M%S)
sed -i 's/^max_log_file =.*/max_log_file = 6/' /etc/audit/auditd.conf
sed -i 's/^num_logs =.*/num_logs = 5/' /etc/audit/auditd.conf
sed -i 's/^max_log_file_action =.*/max_log_file_action = ROTATE/' /etc/audit/auditd.conf
if grep -q '^log_group =' /etc/audit/auditd.conf; then
  sed -i 's/^log_group =.*/log_group = adm/' /etc/audit/auditd.conf
else
  echo 'log_group = adm' >> /etc/audit/auditd.conf
fi

echo "[3/4] Writing targeted low-noise Guardian SOC audit rules..."
cat <<'EOF' > /etc/audit/rules.d/99-guardian-soc.rules
# Guardian SOC — High-signal, low-overhead kernel audit rules
# Buffer cap & backlog safety so kernel never stalls
-b 2048
-f 1

# 1. Monitor executions by web/unprivileged UIDs (www-data=33) for instant RCE capture
-a always,exit -F arch=b64 -S execve -F euid=33 -k guardian_exec

# 2. Monitor executions directly out of temp/memory staging paths
-w /tmp -p x -k guardian_exec
-w /dev/shm -p x -k guardian_exec
-w /var/tmp -p x -k guardian_exec

# 3. Monitor sensitive identity, persistence & Docker socket access
-w /etc/shadow -p rwa -k guardian_shadow
-w /etc/sudoers -p wa -k guardian_shadow
-w /etc/passwd -p wa -k guardian_shadow
-w /var/run/docker.sock -p wa -k guardian_docker
EOF

TARGET_USER="${SUDO_USER:-${USER:-root}}"
echo "[4/4] Enabling auditd and granting adm read access to ${TARGET_USER}..."
if [[ "${TARGET_USER}" != "root" ]]; then
  usermod -aG adm "${TARGET_USER}" || true
fi
augenrules --load
systemctl enable --now auditd
chmod 750 /var/log/audit || true
chgrp -R adm /var/log/audit || true
chmod 640 /var/log/audit/audit.log || true

echo ""
echo "✅ Kernel auditd aktif! Verifikasi rule aktif:"
auditctl -l | grep guardian_ || true
echo ""
echo "ℹ️ Restart user service agar grup adm langsung terbaca Guardian SOC:"
echo "   systemctl --user restart guardian-soc"
