#!/usr/bin/env bash
# Generate a chmod 600 .env file with fresh BOT_HUB_ADMIN_TOKEN and BOT_HUB_KEK
# for Docker / personal servers / VPS without printing any secret value.
# Never overwrites an existing .env unless --force is passed (protects BOT_HUB_KEK).
set -euo pipefail

ENV_FILE=".env"
MODE="standard"
PUBLIC_URL=""
TRUST_PROXY=""
RUN_UP=0
FORCE=0

usage() {
  cat <<'EOF'
usage: ./scripts/init-env.sh [options]
  --mode standard|private   Hub mode (default: standard)
  --public-url <url>        Set BOT_HUB_PUBLIC_URL (e.g. https://bots.example.com)
  --trust-proxy 0|1         Set BOT_HUB_TRUST_PROXY (default: 1 if --public-url is set, else 0)
  --env-file <path>         Output env file (default: .env)
  --up                      Run `docker compose up -d --build` after creating the env file
  --force                   Overwrite an existing env file (WARNING: replaces BOT_HUB_KEK!)
  -h, --help                Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode) MODE="${2:?missing value for --mode}"; shift 2 ;;
    --public-url) PUBLIC_URL="${2:?missing value for --public-url}"; shift 2 ;;
    --trust-proxy) TRUST_PROXY="${2:?missing value for --trust-proxy}"; shift 2 ;;
    --env-file) ENV_FILE="${2:?missing value for --env-file}"; shift 2 ;;
    --up) RUN_UP=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown option '$1'" >&2; usage >&2; exit 1 ;;
  esac
done

if [ "$MODE" != "standard" ] && [ "$MODE" != "private" ]; then
  echo "error: --mode must be 'standard' or 'private'" >&2
  exit 1
fi
if [ -z "$TRUST_PROXY" ]; then
  if [ -n "$PUBLIC_URL" ]; then
    TRUST_PROXY="1"
  else
    TRUST_PROXY="0"
  fi
fi
if [ "$TRUST_PROXY" != "0" ] && [ "$TRUST_PROXY" != "1" ]; then
  echo "error: --trust-proxy must be '0' or '1'" >&2
  exit 1
fi

ALLOW_NON_LOOPBACK="0"
if [ "$MODE" = "private" ]; then
  # Docker Compose binds 0.0.0.0:8787 inside the container and publishes 127.0.0.1:8787 on the host.
  ALLOW_NON_LOOPBACK="1"
fi

if [ -f "$ENV_FILE" ] && [ "$FORCE" -ne 1 ]; then
  echo "${ENV_FILE} already exists; keeping existing BOT_HUB_KEK and BOT_HUB_ADMIN_TOKEN (pass --force to overwrite)."
else
  if ! command -v openssl >/dev/null 2>&1; then
    echo "error: openssl is required to generate random secrets." >&2
    exit 1
  fi
  ADMIN_TOKEN="bha_$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')"
  KEK="$(openssl rand -base64 32 | tr -d '\n')"
  umask 077
  {
    printf 'BOT_HUB_MODE=%s\n' "$MODE"
    if [ "$ALLOW_NON_LOOPBACK" = "1" ]; then
      printf 'BOT_HUB_ALLOW_PRIVATE_NON_LOOPBACK=1\n'
    fi
    printf 'BOT_HUB_TRUST_PROXY=%s\n' "$TRUST_PROXY"
    if [ -n "$PUBLIC_URL" ]; then
      printf 'BOT_HUB_PUBLIC_URL=%s\n' "$PUBLIC_URL"
    fi
    printf 'BOT_HUB_ADMIN_TOKEN=%s\n' "$ADMIN_TOKEN"
    printf 'BOT_HUB_KEK=%s\n' "$KEK"
  } > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  unset ADMIN_TOKEN KEK
  echo "Created ${ENV_FILE} (mode 0600, mode=${MODE}, trust_proxy=${TRUST_PROXY}; secret values omitted)."
fi

if [ "$RUN_UP" -eq 1 ]; then
  docker compose --env-file "$ENV_FILE" up -d --build
  echo "bot-hub started on http://127.0.0.1:8787 (health: http://127.0.0.1:8787/healthz)."
else
  echo "Next: docker compose --env-file ${ENV_FILE} up -d --build"
fi
