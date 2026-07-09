#!/usr/bin/env bash
# 10 — host firewall: allow ONLY 22 (SSH), 80 (ACME/redirect), 443 (HTTPS).
# Idempotent (ufw rules are set-like). The app's loopback port (8088) is NEVER
# opened — the reverse proxy is the only public listener (DEPLOY_CLOUD.md §4).
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"
require_root

log "configuring ufw: deny inbound, allow 22/80/443"
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp    comment 'SSH'
ufw allow 80/tcp    comment 'HTTP (ACME challenge + redirect to HTTPS)'
ufw allow 443/tcp   comment 'HTTPS (reverse proxy)'

# Enable non-interactively (safe to re-run).
ufw --force enable
log "firewall status:"
ufw status verbose

# Explicit self-check: 8088 must NOT be listed as allowed from anywhere public.
if ufw status | grep -qE '(^|[[:space:]])(8088)([/[:space:]]|$)'; then
  warn "port ${IGNI_BIND_PORT} appears in ufw rules — it must stay closed to the public. Review §4."
fi
