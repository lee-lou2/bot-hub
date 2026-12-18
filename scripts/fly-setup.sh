#!/usr/bin/env bash
# Generate fresh BOT_HUB_ADMIN_TOKEN and BOT_HUB_KEK and import them into Fly.io
# without printing any secret value to stdout/stderr.
set -euo pipefail

if ! command -v fly >/dev/null 2>&1; then
  echo "error: flyctl ('fly') is not installed. See https://fly.io/docs/flyctl/install/" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required to generate random secrets." >&2
  exit 1
fi

APP="${1:-}"
if [ -z "$APP" ]; then
  if [ -f fly.toml ]; then
    APP="$(awk -F'"' '/^app[[:space:]]*=/{print $2; exit}' fly.toml)"
  fi
fi
if [ -z "$APP" ]; then
  echo "usage: $0 <fly-app-name>" >&2
  exit 1
fi

ADMIN_FILE="${BOT_HUB_ADMIN_TOKEN_FILE:-.local-test/fly-${APP}-admin-token}"
ADMIN_DIR="$(dirname "$ADMIN_FILE")"
mkdir -p "$ADMIN_DIR"
if [ "$ADMIN_DIR" = ".local-test" ] || [ "$ADMIN_DIR" = "./.local-test" ]; then
  chmod 700 "$ADMIN_DIR"
fi

ADMIN_TOKEN="bha_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
KEK="$(openssl rand -base64 32 | tr -d '\n')"
PUBLIC_URL="https://${APP}.fly.dev"

umask 077
printf '%s\n' "$ADMIN_TOKEN" > "$ADMIN_FILE"
chmod 600 "$ADMIN_FILE"

printf 'BOT_HUB_ADMIN_TOKEN=%s\nBOT_HUB_KEK=%s\nBOT_HUB_PUBLIC_URL=%s\n' \
  "$ADMIN_TOKEN" "$KEK" "$PUBLIC_URL" | fly secrets import --app "$APP" >/dev/null

unset ADMIN_TOKEN KEK

echo "Secrets imported into Fly app '${APP}' (values omitted)."
echo "Admin token saved locally with mode 0600: ${ADMIN_FILE}"
echo "Public URL configured: ${PUBLIC_URL}"
echo "Next: fly deploy --app ${APP}"
