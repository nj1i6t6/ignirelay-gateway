#!/usr/bin/env bash
# Post-deploy evidence collector (READ-ONLY). Prints the facts the Owner pastes
# into the DEPLOY_CLOUD.md §10 USER-GATE table. It makes NO pass/fail claim —
# the Owner reads the output and decides (G12). Run from anywhere with network
# reach to $IGNI_DOMAIN; the TLS/health probes work from the box or a laptop.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"

line() { printf -- '----- %s -----\n' "$*"; }

line "1. HTTPS health (expect HTTP/2 200)"
if curl -sSI "https://$IGNI_DOMAIN/api/v1/health" | head -n1 | grep -q '200'; then
  curl -sSI "https://$IGNI_DOMAIN/api/v1/health" | sed -n '1,6p'
else
  echo "(cloud form /api/v1/health not 200 — trying LAN form /api/health)"
  curl -sSI "https://$IGNI_DOMAIN/api/health" | sed -n '1,6p' || true
fi

line "2. HTTP must redirect to HTTPS (expect 301/308 + Location: https://)"
curl -sSI "http://$IGNI_DOMAIN/api/v1/health" | sed -n '1,6p' || true

line "3. TLS certificate chain (issuer / subject / validity)"
echo | openssl s_client -connect "$IGNI_DOMAIN:443" -servername "$IGNI_DOMAIN" 2>/dev/null \
  | openssl x509 -noout -issuer -subject -dates 2>/dev/null \
  || echo "(openssl probe failed — run from a host that can reach $IGNI_DOMAIN:443)"

line "4. Services active"
for u in caddy "${IGNI_SERVICE_NAME}" "${IGNI_SERVICE_NAME}-backup.timer"; do
  printf '%-28s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || echo 'n/a-here')"
done

line "5. Firewall (expect: deny incoming; 22/80/443 allowed; 8088 NOT public)"
if command -v ufw >/dev/null 2>&1; then ufw status verbose 2>/dev/null || echo "(need root for ufw status)"; fi

line "6. Backups present"
ls -lh "$IGNI_BACKUP_DIR" 2>/dev/null || echo "(no backups dir on this host)"

line "7. App is loopback-only (expect a listener on 127.0.0.1:${IGNI_BIND_PORT}, NOT 0.0.0.0)"
(ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null) | grep ":${IGNI_BIND_PORT}" || echo "(cannot read sockets here)"

echo
echo "Copy the relevant lines above into DEPLOY_CLOUD.md §10. This script asserts nothing."
