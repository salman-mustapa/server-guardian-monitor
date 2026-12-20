#!/usr/bin/env bash
# ==============================================================================
# Guardian SOC — Anti-Tamper Immutable File Lock (chattr +i)
# Prevents malware, ransomware, or a compromised non-root shell from deleting,
# modifying, or disabling Guardian SOC's own defense scripts and service unit.
#
# Usage:
#   sudo bash harden-self-defense.sh lock     # Lock core defense files (immutable)
#   sudo bash harden-self-defense.sh unlock   # Unlock temporarily before git pull / upgrade
#   sudo bash harden-self-defense.sh status   # Check immutable status
# ==============================================================================
set -euo pipefail

ACTION="${1:-status}"
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_USER="${SUDO_USER:-${USER:-root}}"
USER_HOME="$(getent passwd "${TARGET_USER}" | cut -d: -f6 || echo "${HOME}")"

CORE_FILES=(
  "${BASE_DIR}/monitor.py"
  "${BASE_DIR}/security_watcher.py"
  "${BASE_DIR}/soc_engine.py"
  "${BASE_DIR}/soc_daemon.py"
  "${BASE_DIR}/soc_web.py"
  "${BASE_DIR}/soc_ui.html"
  "${BASE_DIR}/run-security-watcher.sh"
  "${BASE_DIR}/run.sh"
  "${BASE_DIR}/on-reboot.sh"
  "${USER_HOME}/.config/systemd/user/guardian-soc.service"
)

case "${ACTION}" in
  lock)
    if [[ "${EUID}" -ne 0 ]]; then
      echo "Harap jalankan dengan sudo: sudo bash $0 lock" >&2
      exit 1
    fi
    for f in "${CORE_FILES[@]}"; do
      if [[ -f "${f}" ]]; then
        chattr +i "${f}"
        echo "  [LOCKED +i] ${f}"
      fi
    done
    echo ""
    echo "✅ Anti-Tamper Lock AKTIF. File proteksi Guardian SOC kini immutable (tidak bisa diubah/dihapus malware)."
    echo "ℹ️ Sebelum melakukan update/git pull di masa depan, jalankan: sudo bash $0 unlock"
    ;;
  unlock)
    if [[ "${EUID}" -ne 0 ]]; then
      echo "Harap jalankan dengan sudo: sudo bash $0 unlock" >&2
      exit 1
    fi
    for f in "${CORE_FILES[@]}"; do
      if [[ -f "${f}" ]]; then
        chattr -i "${f}" 2>/dev/null || true
        echo "  [UNLOCKED ] ${f}"
      fi
    done
    echo "✅ File Guardian SOC dibuka sementara untuk maintenance/update."
    ;;
  status)
    echo "Status immutable (+i) file inti Guardian SOC:"
    for f in "${CORE_FILES[@]}"; do
      if [[ -f "${f}" ]]; then
        lsattr "${f}" 2>/dev/null || echo "  (lsattr unavailable) ${f}"
      fi
    done
    ;;
  *)
    echo "Usage: sudo bash $0 {lock|unlock|status}" >&2
    exit 1
    ;;
esac
