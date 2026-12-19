#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCK_FILE="/tmp/server-guardian-monitor.lock"
LOG_FILE="$DIR/monitor.log"

# Keep monitor.log under ~500 KB
if [ -f "$LOG_FILE" ] && [ "$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)" -gt 512000 ]; then
  tail -n 200 "$LOG_FILE" > "$LOG_FILE.tmp" && mv "$LOG_FILE.tmp" "$LOG_FILE"
fi

exec /usr/bin/flock -n "$LOCK_FILE" /usr/bin/python3 "$DIR/monitor.py" >> "$LOG_FILE" 2>&1
