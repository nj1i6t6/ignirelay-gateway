#!/usr/bin/env bash
# Shared helpers + env loader for the IgniRelay cloud deploy scripts (E2).
#
# Every 0*/…_*.sh script sources this first. It loads deploy.env (copied from
# deploy.env.example by the operator), applies defaults, and provides log/root
# helpers. No secret ever lives here or in deploy.env — real secrets are
# generated on the box (config-init) into files with permission 600, outside
# the repo tree (§ DEPLOY_CLOUD.md).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${IGNI_ENV_FILE:-$HERE/deploy.env}"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "FATAL: $ENV_FILE not found." >&2
  echo "       cp $HERE/deploy.env.example $HERE/deploy.env  then edit it." >&2
  exit 2
fi

# shellcheck disable=SC1090
source "$ENV_FILE"

# --- required -----------------------------------------------------------------
: "${IGNI_DOMAIN:?set IGNI_DOMAIN in deploy.env (the public FQDN of this VPS)}"
: "${IGNI_ACME_EMAIL:?set IGNI_ACME_EMAIL in deploy.env (ACME/LetsEncrypt contact)}"

# --- defaults (override in deploy.env) ---------------------------------------
IGNI_SERVICE_USER="${IGNI_SERVICE_USER:-ignirelay}"
IGNI_SRC_DIR="${IGNI_SRC_DIR:-/opt/ignirelay/src}"
IGNI_STATE_DIR="${IGNI_STATE_DIR:-/opt/ignirelay}"
IGNI_BIND_HOST="${IGNI_BIND_HOST:-127.0.0.1}"
IGNI_BIND_PORT="${IGNI_BIND_PORT:-8088}"
IGNI_CLOUD_CONFIG="${IGNI_CLOUD_CONFIG:-$IGNI_STATE_DIR/cloud_config.json}"
IGNI_DB_PATH="${IGNI_DB_PATH:-$IGNI_STATE_DIR/data/gateway.sqlite}"
IGNI_BACKUP_DIR="${IGNI_BACKUP_DIR:-$IGNI_STATE_DIR/backups}"
IGNI_BACKUP_KEEP_DAYS="${IGNI_BACKUP_KEEP_DAYS:-14}"
IGNI_SERVICE_NAME="${IGNI_SERVICE_NAME:-ignirelay-cloud}"

export IGNI_DOMAIN IGNI_ACME_EMAIL IGNI_SERVICE_USER IGNI_SRC_DIR IGNI_STATE_DIR \
  IGNI_BIND_HOST IGNI_BIND_PORT IGNI_CLOUD_CONFIG IGNI_DB_PATH IGNI_BACKUP_DIR \
  IGNI_BACKUP_KEEP_DAYS IGNI_SERVICE_NAME

log()  { printf '\n[deploy] %s\n' "$*"; }
warn() { printf '\n[deploy][warn] %s\n' "$*" >&2; }

require_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "This step must run as root. Re-run with: sudo $0 $*" >&2
    exit 2
  fi
}

# Render a *.tmpl file with envsubst. The rendered templates reference only
# ${IGNI_*} vars; reverse-proxy placeholders use brace syntax with no '$'
# (e.g. the Caddy {remote_host} token), so they pass through. Prints to stdout.
render_tmpl() {
  local tmpl="$1"
  # Restrict substitution to the exported IGNI_* names for safety.
  local names shellfmt=""
  for names in $(compgen -v | grep '^IGNI_'); do
    shellfmt+="\${$names} "
  done
  envsubst "$shellfmt" < "$tmpl"
}
