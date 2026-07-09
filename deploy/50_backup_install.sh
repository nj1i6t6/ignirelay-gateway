#!/usr/bin/env bash
# 50 — install the daily backup service+timer. Idempotent.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"
require_root

svc="/etc/systemd/system/${IGNI_SERVICE_NAME}-backup.service"
tmr="/etc/systemd/system/${IGNI_SERVICE_NAME}-backup.timer"

log "rendering $svc and $tmr"
render_tmpl "$HERE/ignirelay-backup.service.tmpl" > "$svc"; chmod 644 "$svc"
render_tmpl "$HERE/ignirelay-backup.timer.tmpl"   > "$tmr"; chmod 644 "$tmr"

systemctl daemon-reload
systemctl enable --now "${IGNI_SERVICE_NAME}-backup.timer"

log "running one backup now to prove the path works"
systemctl start "${IGNI_SERVICE_NAME}-backup.service" || true

log "timer state:"
systemctl --no-pager list-timers "${IGNI_SERVICE_NAME}-backup.timer" || true
log "backups present:"
ls -lh "$IGNI_BACKUP_DIR" 2>/dev/null || warn "no backups yet — check journalctl -u ${IGNI_SERVICE_NAME}-backup"
