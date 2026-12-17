#!/usr/bin/env bash
# run_oidc.sh — opt-in E2E for OIDC admin-session keep-alive and absolute lifetime
# (ADR-024, ADR-011; issue #403 gap G7).
#
# Brings up a mock OIDC IdP, the gate (built from this repo, session_ttl=10s,
# session_max_lifetime=30s) and a curl/sqlite client container under the compose
# project `shieldoo-e2e-oidc`, runs checks.sh inside the client, and always tears
# the project down (volumes included). No host ports are published.
#
# Usage:  tests/e2e-shell/oidc/run_oidc.sh          (or: make test-e2e-oidc)
# Env:    SGW_PLATFORM   optional, e.g. linux/amd64 (default: native)
#         SKIP_BUILD=1   reuse an existing shieldoo-gate:e2e-oidc image (no rebuild)
#         KEEP_STACK=1   skip teardown for debugging (remember to `down -v` yourself)
# Exit:   0 when every check passes, non-zero otherwise.

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="shieldoo-e2e-oidc"
COMPOSE=(docker compose -p "$PROJECT" -f "$DIR/docker-compose.oidc.yml")

teardown() {
    local rc=$?
    if [ "$rc" -ne 0 ] || [ "${SHOW_LOGS:-0}" = "1" ]; then
        echo "--- gate logs (tail) ---"
        "${COMPOSE[@]}" logs --no-color --tail=60 gate 2>/dev/null || true
    fi
    if [ "${KEEP_STACK:-0}" = "1" ]; then
        echo "KEEP_STACK=1 — leaving project $PROJECT running"
    else
        "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    fi
    echo "==> run_oidc.sh finished in $(( $(date +%s) - start ))s (exit $rc)"
    exit "$rc"
}
start=$(date +%s)
trap teardown EXIT INT TERM

# Start from a clean slate (a previous aborted run may have left a volume behind).
"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true

if [ "${SKIP_BUILD:-0}" = "1" ]; then
    echo "==> SKIP_BUILD=1 — reusing shieldoo-gate:e2e-oidc"
else
    echo "==> Building gate image (shieldoo-gate:e2e-oidc)"
    "${COMPOSE[@]}" build gate
fi

echo "==> Starting mock IdP + client"
"${COMPOSE[@]}" up -d --wait idp client

# The gate runs OIDC discovery once at startup and exits if the IdP is not up yet,
# so wait for the discovery document before starting it. (The IdP image is
# distroless, so this probe runs from the client container.)
echo "==> Waiting for IdP discovery"
for _ in $(seq 1 60); do
    if "${COMPOSE[@]}" exec -T client curl -fsS -o /dev/null \
        http://idp:8080/default/.well-known/openid-configuration 2>/dev/null; then
        break
    fi
    sleep 1
done
"${COMPOSE[@]}" exec -T client curl -fsS -o /dev/null \
    http://idp:8080/default/.well-known/openid-configuration

echo "==> Starting gate"
"${COMPOSE[@]}" up -d --wait gate

echo "==> Running checks"
"${COMPOSE[@]}" exec -T client bash /e2e/checks.sh
