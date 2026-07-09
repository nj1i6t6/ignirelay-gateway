#!/usr/bin/env bash
# Restore drill / real restore from a gzipped backup.
#
#   restore.sh --drill [<backup.gz>]     (default) restore to a scratch copy,
#                                        run integrity_check + event count,
#                                        report, and leave prod UNTOUCHED.
#   restore.sh --to-prod <backup.gz>     stop service, snapshot current DB aside,
#                                        replace prod DB, integrity-check, start.
#
# With no <backup.gz>, the newest file in $IGNI_BACKUP_DIR is used.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"

MODE="--drill"
BACKUP=""
for arg in "$@"; do
  case "$arg" in
    --drill|--to-prod) MODE="$arg" ;;
    *) BACKUP="$arg" ;;
  esac
done

if [[ -z "$BACKUP" ]]; then
  BACKUP="$(ls -1t "$IGNI_BACKUP_DIR"/gateway-*.sqlite.gz 2>/dev/null | head -n1 || true)"
fi
if [[ -z "$BACKUP" || ! -f "$BACKUP" ]]; then
  echo "FATAL: no backup file (looked in $IGNI_BACKUP_DIR). Pass one explicitly." >&2
  exit 2
fi
log "using backup: $BACKUP"

check_and_report() {  # <sqlite file>
  local f="$1"
  local integ count
  integ="$(sqlite3 "$f" 'PRAGMA integrity_check;')"
  count="$(sqlite3 "$f" 'SELECT COUNT(*) FROM events;' 2>/dev/null || echo '?')"
  echo "  integrity_check : $integ"
  echo "  events rows     : $count"
  [[ "$integ" == "ok" ]]
}

if [[ "$MODE" == "--drill" ]]; then
  scratch="$(mktemp -d)"
  trap 'rm -rf "$scratch"' EXIT
  log "DRILL: restoring to scratch (prod DB is not touched)"
  gunzip -c "$BACKUP" > "$scratch/restored.sqlite"
  if check_and_report "$scratch/restored.sqlite"; then
    log "DRILL PASS — backup is restorable and internally consistent."
  else
    echo "DRILL FAIL — integrity_check did not return ok." >&2
    exit 1
  fi
  exit 0
fi

# --to-prod
require_root
log "TO-PROD: replacing $IGNI_DB_PATH from $BACKUP"
tmp="$(mktemp)"
gunzip -c "$BACKUP" > "$tmp"
log "verifying the restore candidate before swapping"
check_and_report "$tmp" || { echo "refusing to install a corrupt backup" >&2; rm -f "$tmp"; exit 1; }

systemctl stop "${IGNI_SERVICE_NAME}" || true
if [[ -f "$IGNI_DB_PATH" ]]; then
  aside="$IGNI_DB_PATH.pre-restore.$(date +%Y%m%d-%H%M%S)"
  log "snapshotting current DB aside -> $aside"
  cp -a "$IGNI_DB_PATH" "$aside"
fi
install -m 600 -o "$IGNI_SERVICE_USER" -g "$IGNI_SERVICE_USER" "$tmp" "$IGNI_DB_PATH"
rm -f "$tmp"
systemctl start "${IGNI_SERVICE_NAME}"
log "restore complete; service restarted. Verify with deploy/verify.sh"
