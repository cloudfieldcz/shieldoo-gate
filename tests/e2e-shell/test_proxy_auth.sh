#!/usr/bin/env bash
# test_proxy_auth.sh — Proxy API key authentication e2e tests
# Sourced by run_all.sh; defines test_proxy_auth(). Do NOT set -e here.

test_proxy_auth() {
    log_section "Proxy Authentication Tests"

    # These tests only run when proxy auth is enabled (SGW_PROXY_AUTH_ENABLED=true).
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" != "true" ]; then
        log_skip "Proxy auth tests: SGW_PROXY_AUTH_ENABLED is not true"
        return
    fi

    local global_token="${SGW_PROXY_TOKEN:-}"

    # ------------------------------------------------------------------
    # 1. Unauthenticated request → 401
    # ------------------------------------------------------------------
    local status
    status=$(curl -s -o /dev/null -w "%{http_code}" "${E2E_PYPI_URL}/simple/")
    assert_eq "Proxy auth: unauthenticated PyPI request returns 401" "401" "$status"

    # ------------------------------------------------------------------
    # 2. Wrong token → 401
    # ------------------------------------------------------------------
    status=$(curl -s -o /dev/null -w "%{http_code}" -u "user:wrong-token" "${E2E_PYPI_URL}/simple/")
    assert_eq "Proxy auth: wrong token returns 401" "401" "$status"

    # ------------------------------------------------------------------
    # 3. Global token → 200 (if configured)
    # ------------------------------------------------------------------
    if [ -n "$global_token" ]; then
        status=$(curl -s -o /dev/null -w "%{http_code}" -u "ci-bot:${global_token}" "${E2E_PYPI_URL}/simple/")
        assert_eq "Proxy auth: global token allows PyPI access" "200" "$status"

        # Also test npm
        status=$(curl -s -o /dev/null -w "%{http_code}" -u "ci-bot:${global_token}" "${E2E_NPM_URL}/chalk")
        assert_eq "Proxy auth: global token allows npm access" "200" "$status"
    else
        log_skip "Proxy auth: global token not configured, skipping global token tests"
    fi

    # ------------------------------------------------------------------
    # 4. Create PAT via admin API. The api-keys routes exist only when OIDC
    #    auth AND proxy_auth are on (server.go SetProxyAuth). The main passes
    #    run without OIDC, so 404 is the contract; the PAT flow runs in
    #    tests/e2e-shell/oidc (make test-e2e-oidc).
    # ------------------------------------------------------------------
    local create_resp create_code create_body
    create_body=$(mktemp)
    create_code=$(admin_curl -s -o "$create_body" -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/api-keys" \
        -H "Content-Type: application/json" \
        -d '{"name":"e2e-test-key"}' 2>/dev/null) || create_code="000"
    create_resp=$(cat "$create_body")
    rm -f "$create_body"

    # chi's plain-text 404 means "route not mounted", not a gate JSON error.
    if [ "$create_code" = "404" ] && [[ "$create_resp" == *"404 page not found"* ]]; then
        log_pass "Proxy auth: api-keys routes not mounted without OIDC auth (404); PAT flow runs in make test-e2e-oidc"
    else
        # The body is not printed: a 201 would carry a live PAT.
        log_fail "Proxy auth: POST /api/v1/api-keys returned ${create_code}, want chi's plain 404 (no main pass enables OIDC)"
    fi

    # ------------------------------------------------------------------
    # 9. Docker auth (if global token available)
    # ------------------------------------------------------------------
    if [ -n "$global_token" ]; then
        status=$(curl -s -o /dev/null -w "%{http_code}" -u "ci-bot:${global_token}" "${E2E_DOCKER_URL}/v2/")
        # Docker /v2/ should return 200 or 401 with WWW-Authenticate
        if [ "$status" = "200" ] || [ "$status" = "401" ]; then
            log_pass "Proxy auth: Docker /v2/ endpoint responds (status: ${status})"
        else
            log_fail "Proxy auth: Docker /v2/ unexpected status: ${status}"
        fi
    fi

    # ------------------------------------------------------------------
    # 10. Verify WWW-Authenticate header on 401
    # ------------------------------------------------------------------
    local www_auth
    www_auth=$(curl -s -D - -o /dev/null "${E2E_PYPI_URL}/simple/" | grep -i "WWW-Authenticate" || true)
    if [[ "$www_auth" == *"Basic"* ]]; then
        log_pass "Proxy auth: 401 includes WWW-Authenticate: Basic header"
    else
        log_fail "Proxy auth: 401 missing WWW-Authenticate: Basic header"
    fi
}
