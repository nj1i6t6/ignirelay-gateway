#!/usr/bin/env bash
# 40 — install + enable the systemd service (non-root uvicorn on loopback).
# Idempotent: re-rendering the unit and re-enabling is safe.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"
require_root

if [[ ! -x "$IGNI_SRC_DIR/.venv/bin/uvicorn" ]]; then
  echo "FATAL: venv/uvicorn missing — run 20_app.sh first." >&2
  exit 2
fi

UNIT="/etc/systemd/system/${IGNI_SERVICE_NAME}.service"
log "rendering $UNIT"
render_tmpl "$HERE/ignirelay-cloud.service.tmpl" > "$UNIT"
chmod 644 "$UNIT"

log "reloading systemd + enabling ${IGNI_SERVICE_NAME}"
systemctl daemon-reload
systemctl enable --now "${IGNI_SERVICE_NAME}"

log "service status:"
systemctl --no-pager --full status "${IGNI_SERVICE_NAME}" || true

log "loopback self-check (health needs no token):"
# Cloud form serves /api/v1/health; LAN form serves /api/health. Try both.
if curl -fsS "http://${IGNI_BIND_HOST}:${IGNI_BIND_PORT}/api/v1/health" 2>/dev/null; then
  echo
elif curl -fsS "http://${IGNI_BIND_HOST}:${IGNI_BIND_PORT}/api/health" 2>/dev/null; then
  echo
else
  warn "health endpoint not answering on loopback yet — check: journalctl -u ${IGNI_SERVICE_NAME} -e"
fi
