#!/usr/bin/env bash
# 00 — OS prerequisites + non-root service user + directory layout. Idempotent.
#
# Installs: python3 venv/pip, sqlite3 (backups), ufw (firewall), curl, gettext
# (envsubst), gnupg/apt-transport-https (Caddy repo in 30_proxy.sh).
# Creates a no-login system user and the state/data/backup directories.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"
require_root

log "apt: installing base packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  python3 python3-venv python3-pip \
  sqlite3 ufw curl ca-certificates gnupg gettext-base \
  debian-keyring debian-archive-keyring apt-transport-https

if id -u "$IGNI_SERVICE_USER" >/dev/null 2>&1; then
  log "service user '$IGNI_SERVICE_USER' already exists"
else
  log "creating no-login system user '$IGNI_SERVICE_USER'"
  useradd --system --create-home --home-dir "$IGNI_STATE_DIR" \
    --shell /usr/sbin/nologin "$IGNI_SERVICE_USER"
fi

log "ensuring directory layout"
install -d -o "$IGNI_SERVICE_USER" -g "$IGNI_SERVICE_USER" -m 0750 "$IGNI_STATE_DIR"
install -d -o "$IGNI_SERVICE_USER" -g "$IGNI_SERVICE_USER" -m 0750 "$(dirname "$IGNI_DB_PATH")"
install -d -o "$IGNI_SERVICE_USER" -g "$IGNI_SERVICE_USER" -m 0750 "$IGNI_BACKUP_DIR"
install -d -o root -g root -m 0755 "$(dirname "$IGNI_SRC_DIR")"

log "done. Next: put the ignirelay-gateway checkout at $IGNI_SRC_DIR, then run 10_firewall.sh"
