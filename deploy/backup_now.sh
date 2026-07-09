#!/usr/bin/env bash
# Take one consistent SQLite backup, verify it, gzip it, prune old ones.
# Safe to run against the LIVE DB (uses the online-backup API, not a file copy)
# and safe to run repeatedly. Invoked by the daily timer (50_backup_install.sh)
# and by the operator on demand. Runs as the service user; needs no root.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"

if [[ ! -f "$IGNI_DB_PATH" ]]; then
  echo "FATAL: DB not found at $IGNI_DB_PATH" >&2
  exit 2
fi

install -d -m 0750 "$IGNI_BACKUP_DIR"
ts="$(date +%Y%m%d-%H%M%S)"
dest="$IGNI_BACKUP_DIR/gateway-$ts.sqlite"

log "backing up $IGNI_DB_PATH -> $dest"
# .backup is a hot, consistent snapshot even while the service is writing.
sqlite3 "$IGNI_DB_PATH" ".backup '$dest'"

log "integrity check on the backup"
res="$(sqlite3 "$dest" 'PRAGMA integrity_check;')"
if [[ "$res" != "ok" ]]; then
  echo "FATAL: backup failed integrity_check: $res" >&2
  rm -f "$dest"
  exit 1
fi

gzip -f "$dest"
chmod 600 "$dest.gz"
log "wrote $dest.gz ($(du -h "$dest.gz" | cut -f1))"

log "pruning backups older than ${IGNI_BACKUP_KEEP_DAYS} days"
find "$IGNI_BACKUP_DIR" -name 'gateway-*.sqlite.gz' -type f \
  -mtime +"$IGNI_BACKUP_KEEP_DAYS" -print -delete

log "current backups:"
ls -lh "$IGNI_BACKUP_DIR"
