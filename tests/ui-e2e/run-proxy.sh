#!/usr/bin/env bash
# run-proxy.sh — runs the proxy-backed UI spec (ui/e2e/typosquat-override.spec.ts)
# against its OWN throwaway gate with proxy auth on.
#
# The spec creates projects, a typosquat block and overrides, so it cannot share
# the empty-state gate of run.sh (the visual baselines expect empty pages). This
# script brings up the same UI gate with SGW_PROXY_AUTH_ENABLED=true and a random
# token, runs only that spec in the pinned Playwright container with
# SGW_UI_E2E_PROXY set, and tears the stack down (down -v) afterwards.
#
# Usage: tests/ui-e2e/run-proxy.sh [--db sqlite|postgres]
#   --db postgres layers docker-compose.ui-pg.yml (PostgreSQL instead of SQLite).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
COMPOSE=(--env-file "${SCRIPT_DIR}/gate.env" -f "${REPO_ROOT}/tests/e2e-shell/docker-compose.e2e.yml" -f "${SCRIPT_DIR}/docker-compose.ui.yml")
DB=sqlite
while [ $# -gt 0 ]; do
  case "$1" in
    --db) DB="${2:-}"; shift 2 ;;
    --db=*) DB="${1#--db=}"; shift ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
case "$DB" in
  sqlite) ;;
  postgres) COMPOSE+=(-f "${SCRIPT_DIR}/docker-compose.ui-pg.yml") ;;
  *) echo "--db must be sqlite or postgres" >&2; exit 2 ;;
esac
GATE_INTERNAL_URL="http://shieldoo-gate:8080"
GATE_HOST_HEALTH="http://localhost:18080/api/v1/health"
# Same pinned image as run.sh (amd64 digest); bump both together.
PW_IMAGE="mcr.microsoft.com/playwright:v1.66.0-jammy@sha256:450abbbcc3b15265e0b639598bc34f7c3a494a7c35856053f8f01f74dced1bfb"

export SGW_PROXY_AUTH_ENABLED=true SGW_PROJECTS_MODE=lazy
SGW_PROXY_TOKEN="$(openssl rand -hex 16)"
export SGW_PROXY_TOKEN

cleanup() {
  echo "ui-e2e (proxy): tearing down gate stack..."
  docker compose "${COMPOSE[@]}" down -v --remove-orphans 2>/dev/null || true
}
trap cleanup EXIT

sed -E 's/(ai-scanner|version-diff): "required"/\1: "best_effort"/' \
  "${REPO_ROOT}/tests/e2e-shell/config.e2e.yaml" > "${REPO_ROOT}/tests/e2e-shell/config.ui.yaml"

echo "=== ui-e2e (proxy): starting a fresh gate with proxy auth (db: ${DB}) ==="
docker compose "${COMPOSE[@]}" down -v --remove-orphans 2>/dev/null || true
docker compose "${COMPOSE[@]}" build shieldoo-gate
docker compose "${COMPOSE[@]}" up -d shieldoo-gate
for _ in $(seq 1 150); do
  curl -sf "${GATE_HOST_HEALTH}" >/dev/null 2>&1 && break
  sleep 2
done
if ! curl -sf "${GATE_HOST_HEALTH}" >/dev/null 2>&1; then
  echo "ui-e2e (proxy): gate did not become ready" >&2
  docker compose "${COMPOSE[@]}" logs --tail=120 shieldoo-gate >&2 || true
  exit 1
fi

# With proxy auth on and OIDC off the admin API needs the global token
# (PLAYWRIGHT_ADMIN_TOKEN); the proxy takes it as the Basic-auth password.
docker run --rm \
  --network shieldoo-e2e_proxy-net \
  -v "${REPO_ROOT}/ui:/work" -v /work/node_modules \
  -w /work \
  -e PLAYWRIGHT_BASE_URL="${GATE_INTERNAL_URL}" \
  -e PLAYWRIGHT_NPM_PROXY_URL="http://shieldoo-gate:4873" \
  -e PLAYWRIGHT_PROXY_TOKEN="${SGW_PROXY_TOKEN}" \
  -e PLAYWRIGHT_ADMIN_TOKEN="${SGW_PROXY_TOKEN}" \
  -e SGW_UI_E2E_PROXY=1 \
  -e SGW_UI_E2E_PROXY_AUTH=1 \
  -e CI=1 \
  "${PW_IMAGE}" \
  bash -lc "npm ci && npx playwright test e2e/typosquat-override.spec.ts"
