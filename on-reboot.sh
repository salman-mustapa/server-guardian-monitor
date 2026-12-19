#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="$DIR/monitor.log"

exec /usr/bin/python3 "$DIR/monitor.py" --boot-notify --delay 45 >> "$LOG_FILE" 2>&1
