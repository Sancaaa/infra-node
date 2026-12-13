#!/usr/bin/env bash
set -euo pipefail

# Root-owned atomic binary deploy wrapper invoked via limited sudo by CI/CD (`deployer`).
# Shared by infra-node and workflow-node; keep copies in sync across both repos.

if [ "$#" -ne 4 ]; then
  echo "::error::Usage: deploy-service <app> <stage_dir> <health_port> <version>" >&2
  exit 1
fi

APP="$1"
STAGE_DIR="$2"
PORT="$3"
VERSION="$4"

case "$APP" in
  infra-node|workflow-node) ;;
  *)
    echo "::error::App not allowed: $APP" >&2
    exit 1
    ;;
esac

if ! [[ "$STAGE_DIR" =~ ^/tmp/deploy-(infra-node|workflow-node)-[0-9]+-[0-9]+$ ]] \
   || [ ! -d "$STAGE_DIR" ] || [ -L "$STAGE_DIR" ]; then
  echo "::error::Invalid STAGE_DIR: $STAGE_DIR" >&2
  exit 1
fi
if [ "$(stat -c '%U' "$STAGE_DIR")" != "deployer" ]; then
  echo "::error::STAGE_DIR must be owned by deployer" >&2
  exit 1
fi

if ! [[ "$PORT" =~ ^[0-9]{1,5}$ ]] || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo "::error::Invalid HEALTH_PORT: $PORT" >&2
  exit 1
fi
if ! [[ "$VERSION" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "::error::Invalid version: $VERSION" >&2
  exit 1
fi

BIN_NAME="${APP}-linux-amd64"
BIN_SRC="${STAGE_DIR}/${BIN_NAME}"
SUM_FILE="${STAGE_DIR}/SHA256SUMS"
TARGET="/usr/local/bin/${APP}"

if [ ! -f "$BIN_SRC" ] || [ -L "$BIN_SRC" ] || [ ! -f "$SUM_FILE" ] || [ -L "$SUM_FILE" ]; then
  echo "::error::Incomplete or invalid deploy assets in ${STAGE_DIR}" >&2
  exit 1
fi

echo ">> Verifying SHA-256 (${APP} ${VERSION})..."
(cd "$STAGE_DIR" && sha256sum -c SHA256SUMS)

echo ">> Backing up existing binary & atomic swap..."
if [ -f "$TARGET" ]; then
  cp -a "$TARGET" "${TARGET}.bak"
fi
install -o root -g root -m 0755 "$BIN_SRC" "${TARGET}.new"
mv -f "${TARGET}.new" "$TARGET"

echo ">> Restarting ${APP}.service..."
systemctl restart "${APP}.service"

echo ">> Waiting for healthcheck http://127.0.0.1:${PORT}/ ..."
OK=0
for ((i = 1; i <= 20; i++)); do
  if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}/" >/dev/null 2>&1; then
    OK=1
    break
  fi
  sleep 1
done

if [ "$OK" -ne 1 ]; then
  echo "::error::Healthcheck failed for ${APP} on port ${PORT}!" >&2
  journalctl -u "${APP}.service" -n 40 --no-pager || true
  if [ -f "${TARGET}.bak" ]; then
    echo ">> Rolling back to previous binary..." >&2
    mv -f "${TARGET}.bak" "$TARGET"
    systemctl restart "${APP}.service"
  fi
  exit 1
fi

echo ">> Deploy ${APP} ${VERSION} succeeded and healthy."
