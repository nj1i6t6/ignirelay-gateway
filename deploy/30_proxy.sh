#!/usr/bin/env bash
# 30 — reverse proxy with automatic Let's Encrypt (Caddy). Idempotent.
#
# Caddy terminates TLS on 443, redirects 80→443, auto-obtains + auto-renews a
# real LE certificate for $IGNI_DOMAIN, and reverse-proxies to the loopback app.
# It forwards the client IP (X-Forwarded-For) that the app's per-IP rate limits
# rely on (cloud_api_v1.md §11). No self-signed certificate is ever used (§ red
# line). An nginx+certbot alternative is documented in
# deploy/nginx-ignirelay.conf.example + DEPLOY_CLOUD.md §6.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"
require_root

if ! command -v caddy >/dev/null 2>&1; then
  log "installing Caddy from the official apt repository"
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
    | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
    > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -y
  apt-get install -y caddy
else
  log "Caddy already installed: $(caddy version | head -n1)"
fi

TMPL="$HERE/Caddyfile.example"
DEST="/etc/caddy/Caddyfile"
log "rendering $DEST for $IGNI_DOMAIN"
install -d -m 0755 /etc/caddy
render_tmpl "$TMPL" > "$DEST"

log "validating Caddyfile"
caddy validate --config "$DEST" --adapter caddyfile

log "reloading Caddy (systemd-managed; auto-renew is built in)"
systemctl enable caddy
systemctl reload caddy 2>/dev/null || systemctl restart caddy

cat <<EOF

Caddy is serving $IGNI_DOMAIN. On first request it obtains the LE certificate
(port 80 must be reachable from the internet — see §6). Verify with:
  curl -sSI https://$IGNI_DOMAIN/api/v1/health   # or /api/health on the LAN form
EOF
