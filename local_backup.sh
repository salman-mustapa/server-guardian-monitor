#!/usr/bin/env bash
# ==============================================================================
# Server Guardian — Portable Local Auto-Backup (All Docker DBs, Redis & Configs)
# ==============================================================================
# Auto-discovers ALL running PostgreSQL, MariaDB/MySQL, and Redis containers!
# - Saves DB snapshots with gzip verification + SHA-256 manifest
# - Rotation: keeps up to 7 daily snapshots; on the 8th valid snapshot removes
#   the 7 older ones leaving 1 newest (NEVER deletes old backups on error!)
# - Saves readable docker-compose configs + Docker inventory (7-day retention)
# ==============================================================================
set -uo pipefail
umask 077

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${DIR}/.env"

if [ -f "${ENV_FILE}" ]; then
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
fi

CFG_BACKUP_DIR="${CFG_BACKUP_DIR:-${HOME}/server-backups}"
DB_BACKUP_DIR="${DB_BACKUP_DIR:-${CFG_BACKUP_DIR}/databases}"
SNAP_ROOT="${DB_BACKUP_DIR}/snapshots"
DB_LOG_DIR="${DB_BACKUP_DIR}/logs"
DB_LOG_FILE="${DB_LOG_DIR}/backup.log"
CFG_DAILY_DIR="${CFG_BACKUP_DIR}/daily"
LOCK_FILE="/tmp/server-guardian-local-backup.lock"

ROTATE_TRIGGER=8
KEEP_AFTER_ROTATE=1
CFG_RETENTION=7

mkdir -p "${SNAP_ROOT}" "${DB_LOG_DIR}" "${CFG_DAILY_DIR}"

exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
  echo "[$(date -Iseconds)] [WARN] Another local backup is already running; exiting." >> "${DB_LOG_FILE}"
  exit 1
fi

TS="$(date +%Y-%m-%d_%H%M%S)"
SNAP_DIR="${SNAP_ROOT}/${TS}"
mkdir -p "${SNAP_DIR}"

ERRORS=0
TOTAL_FILES=0

log() {
  echo "[$(date -Iseconds)] $*" >> "${DB_LOG_FILE}"
}

record_err() {
  ERRORS=$((ERRORS + 1))
  log "[ERROR] $*"
}

verify_gz() {
  local f="$1"
  if [ ! -s "$f" ] || ! gzip -t "$f" 2>/dev/null; then
    record_err "Empty or corrupt gzip: $f"
    return 1
  fi
  TOTAL_FILES=$((TOTAL_FILES + 1))
  return 0
}

log "========================================================================"
log "Starting Portable Auto-Backup -> ${SNAP_DIR}"

# ------------------------------------------------------------------------------
# 1. Auto-discover and backup Docker Databases & Redis
# ------------------------------------------------------------------------------
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  while IFS=$'\t' read -r cname cimage; do
    [ -z "${cname}" ] && continue
    img_low="$(echo "${cimage}" | tr '[:upper:]' '[:lower:]')"

    # PostgreSQL
    if echo "${img_low}" | grep -qE '(postgres|postgis|pgvector|timescaledb)'; then
      out_dir="${SNAP_DIR}/pg-${cname}"
      mkdir -p "${out_dir}"
      log "[PG] Backing up ${cname} (${cimage})"
      if docker exec "${cname}" sh -c 'pg_dumpall --globals-only -U "${POSTGRES_USER:-postgres}"' 2>>"${DB_LOG_FILE}" \
          | gzip -c > "${out_dir}/_globals.sql.gz"; then
        verify_gz "${out_dir}/_globals.sql.gz" || true
      else
        record_err "pg_dumpall failed on ${cname}"
      fi
      dbs="$(docker exec "${cname}" sh -c 'psql -U "${POSTGRES_USER:-postgres}" -d postgres -tAc "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;"' 2>>"${DB_LOG_FILE}" || true)"
      while IFS= read -r db; do
        [ -z "${db}" ] && continue
        target="${out_dir}/${db}.sql.gz"
        if docker exec "${cname}" sh -c 'pg_dump -U "${POSTGRES_USER:-postgres}" --clean --if-exists "'"${db}"'"' 2>>"${DB_LOG_FILE}" \
            | gzip -c > "${target}"; then
          verify_gz "${target}" && log "  [OK] pg-${cname}/${db}.sql.gz ($(du -sh "${target}" | awk '{print $1}'))"
        else
          record_err "pg_dump failed for ${cname}/${db}"
        fi
      done <<< "${dbs}"

    # MariaDB / MySQL
    elif echo "${img_low}" | grep -qE '(mariadb|mysql)'; then
      out_dir="${SNAP_DIR}/sql-${cname}"
      mkdir -p "${out_dir}"
      log "[SQL] Backing up ${cname} (${cimage})"
      dump_cmd='
        BIN="$(command -v mariadb-dump || command -v mysqldump)"
        CLI="$(command -v mariadb || command -v mysql)"
        PW="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}"
        if [ -n "$PW" ]; then
          DBS="$($CLI -u root -p"$PW" -Nse "SHOW DATABASES;")"
        else
          DBS="$($CLI -u root -Nse "SHOW DATABASES;")"
        fi
        echo "$DBS"
      '
      dbs="$(docker exec "${cname}" sh -c "${dump_cmd}" 2>>"${DB_LOG_FILE}" || true)"
      while IFS= read -r db; do
        case "${db}" in
          ""|information_schema|performance_schema|mysql|sys) continue ;;
        esac
        target="${out_dir}/${db}.sql.gz"
        if docker exec "${cname}" sh -c '
          BIN="$(command -v mariadb-dump || command -v mysqldump)"
          PW="${MYSQL_ROOT_PASSWORD:-${MARIADB_ROOT_PASSWORD:-}}"
          if [ -n "$PW" ]; then
            "$BIN" -u root -p"$PW" --single-transaction --routines --triggers --events --databases "'"${db}"'"
          else
            "$BIN" -u root --single-transaction --routines --triggers --events --databases "'"${db}"'"
          fi
        ' 2>>"${DB_LOG_FILE}" | gzip -c > "${target}"; then
          verify_gz "${target}" && log "  [OK] sql-${cname}/${db}.sql.gz ($(du -sh "${target}" | awk '{print $1}'))"
        else
          record_err "sql dump failed for ${cname}/${db}"
        fi
      done <<< "${dbs}"

    # Redis
    elif echo "${img_low}" | grep -qE '(^|/)redis(:|$)'; then
      out_dir="${SNAP_DIR}/redis"
      mkdir -p "${out_dir}"
      log "[REDIS] Backing up ${cname}"
      docker exec "${cname}" sh -c 'if [ -n "${REDIS_PASSWORD:-}" ]; then redis-cli -a "$REDIS_PASSWORD" --no-auth-warning SAVE; else redis-cli SAVE; fi' >/dev/null 2>>"${DB_LOG_FILE}" || true
      target="${out_dir}/${cname}.rdb.gz"
      if docker exec "${cname}" sh -c 'cat /data/dump.rdb' 2>>"${DB_LOG_FILE}" | gzip -c > "${target}"; then
        verify_gz "${target}" && log "  [OK] redis/${cname}.rdb.gz ($(du -sh "${target}" | awk '{print $1}'))"
      else
        rm -f "${target}"
        log "  [SKIP] ${cname}: /data/dump.rdb not present"
      fi
    fi
  done < <(docker ps --format '{{.Names}}\t{{.Image}}')
fi

# Generate SHA-256 manifest & verify
(
  cd "${SNAP_DIR}"
  find . -type f -name '*.gz' | sort | xargs -r sha256sum > manifest.sha256
)
chmod -R go-rwx "${SNAP_DIR}"

if [ "${ERRORS}" -eq 0 ] && [ "${TOTAL_FILES}" -gt 0 ]; then
  if (cd "${SNAP_DIR}" && sha256sum -c manifest.sha256 >/dev/null 2>&1); then
    mapfile -t ALL_SNAPS < <(find "${SNAP_ROOT}" -mindepth 1 -maxdepth 1 -type d -name '20*' | sort)
    SNAP_COUNT="${#ALL_SNAPS[@]}"
    if [ "${SNAP_COUNT}" -ge "${ROTATE_TRIGGER}" ]; then
      REMOVE_COUNT=$((SNAP_COUNT - KEEP_AFTER_ROTATE))
      for ((i=0; i<REMOVE_COUNT; i++)); do
        rm -rf "${ALL_SNAPS[$i]}"
        log "  [PRUNED] ${ALL_SNAPS[$i]}"
      done
    fi
  else
    record_err "SHA-256 verification failed; skipping rotation."
  fi
fi

SNAP_SIZE="$(du -sh "${SNAP_DIR}" | awk '{print $1}')"
FINAL_COUNT="$(find "${SNAP_ROOT}" -mindepth 1 -maxdepth 1 -type d -name '20*' | wc -l)"
log "Backup finished | Size: ${SNAP_SIZE} | Files: ${TOTAL_FILES} | Errors: ${ERRORS} | Retained snapshots: ${FINAL_COUNT}"

# ------------------------------------------------------------------------------
# 2. Lightweight Config & Docker Inventory Backup (.tar.gz)
# ------------------------------------------------------------------------------
STAGING="${CFG_DAILY_DIR}/${TS}"
mkdir -p "${STAGING}/compose" "${STAGING}/inventory"

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  docker ps -a --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}" > "${STAGING}/inventory/docker-ps.txt" 2>/dev/null || true
  docker network ls > "${STAGING}/inventory/docker-networks.txt" 2>/dev/null || true
fi

for search_root in /DATA/AppData /opt /srv "${HOME}"; do
  [ -d "${search_root}" ] || continue
  for f in "${search_root}"/*/docker-compose.yml "${search_root}"/*/compose.yml; do
    if [ -r "$f" ]; then
      app="$(basename "$(dirname "$f")")"
      cp -p "$f" "${STAGING}/compose/${app}-$(basename "$f")" 2>/dev/null || true
    fi
  done
done

TAR_FILE="${CFG_DAILY_DIR}/server-config-${TS}.tar.gz"
tar -C "${CFG_DAILY_DIR}" -czf "${TAR_FILE}" "${TS}"
rm -rf "${STAGING}"
chmod 600 "${TAR_FILE}"
ls -1t "${CFG_DAILY_DIR}"/*-*.tar.gz 2>/dev/null | tail -n +$((CFG_RETENTION + 1)) | xargs -r rm -f

exit "${ERRORS}"
