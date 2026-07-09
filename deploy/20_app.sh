#!/usr/bin/env bash
# 20 — Python venv + deps + runtime config (permission 600). Idempotent.
#
# Expects the ignirelay-gateway git checkout already at $IGNI_SRC_DIR.
# Creates a venv, installs the whitelisted deps (fastapi/uvicorn/httpx — MASTER
# 附錄 F), and generates cloud_config.json via the existing `config-init` (random
# admin_token, EMPTY field_secrets). No secret is ever written by this repo — it
# is generated on the box into a 0600 file OUTSIDE the repo tree.
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_lib.sh"
require_root

if [[ ! -f "$IGNI_SRC_DIR/requirements.txt" || ! -d "$IGNI_SRC_DIR/ignirelay_gateway" ]]; then
  echo "FATAL: no ignirelay-gateway checkout at $IGNI_SRC_DIR" >&2
  echo "       git clone <your ignirelay-gateway remote> $IGNI_SRC_DIR   (or adjust IGNI_SRC_DIR)" >&2
  exit 2
fi

log "creating/refreshing venv at $IGNI_SRC_DIR/.venv"
if [[ ! -x "$IGNI_SRC_DIR/.venv/bin/python" ]]; then
  python3 -m venv "$IGNI_SRC_DIR/.venv"
fi
"$IGNI_SRC_DIR/.venv/bin/pip" install --upgrade pip
"$IGNI_SRC_DIR/.venv/bin/pip" install -r "$IGNI_SRC_DIR/requirements.txt"

# Ownership so the service user can read the code and write the venv/state.
chown -R "$IGNI_SERVICE_USER":"$IGNI_SERVICE_USER" "$IGNI_SRC_DIR/.venv"

if [[ -f "$IGNI_CLOUD_CONFIG" ]]; then
  log "config already present at $IGNI_CLOUD_CONFIG (not overwriting — protects the live token)"
else
  log "generating $IGNI_CLOUD_CONFIG (random admin_token, empty field_secrets)"
  install -d -o "$IGNI_SERVICE_USER" -g "$IGNI_SERVICE_USER" -m 0750 "$(dirname "$IGNI_DB_PATH")"
  # Run as the service user so the file is owned correctly from the start.
  sudo -u "$IGNI_SERVICE_USER" \
    "$IGNI_SRC_DIR/.venv/bin/python" -m ignirelay_gateway.cli \
    --config "$IGNI_CLOUD_CONFIG" config-init --db-path "$IGNI_DB_PATH"
fi

# Lock the config down regardless of how it got there (§12.3, G14).
chown "$IGNI_SERVICE_USER":"$IGNI_SERVICE_USER" "$IGNI_CLOUD_CONFIG"
chmod 600 "$IGNI_CLOUD_CONFIG"

log "config permissions:"
ls -l "$IGNI_CLOUD_CONFIG"
cat <<EOF

Next:
  * Add each field's base64 field_join_secret to "field_secrets_b64" in
    $IGNI_CLOUD_CONFIG  (installed out-of-band; see node_provisioning_v1.md).
    The full documented key set is in deploy/cloud_config.json.example.
  * Then run 30_proxy.sh (TLS) and 40_service.sh (systemd).
EOF
