#!/usr/bin/env bash
# helpers.sh — Shared utilities for Shieldoo Gate e2e shell tests
# DO NOT set -euo pipefail here; this file is sourced by callers that manage it.
# run_all.sh runs with `set -euo pipefail`, so a helper must not let a failing
# command substitution or pipeline end a suite: guard them with `|| true`.

# ---------------------------------------------------------------------------
# Colors
# ---------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# ---------------------------------------------------------------------------
# Test counters
# ---------------------------------------------------------------------------
TESTS_PASSED=0
TESTS_FAILED=0
TESTS_SKIPPED=0

# ---------------------------------------------------------------------------
# Port and URL exports
# ---------------------------------------------------------------------------
# When running on the host, tests use localhost + mapped ports.
# When running inside the test-runner container (docker-compose), the SGW_*
# environment variables override these with container-internal URLs.
# ---------------------------------------------------------------------------
export E2E_PYPI_PORT=15010
export E2E_NPM_PORT=14873
export E2E_NUGET_PORT=15001
export E2E_DOCKER_PORT="${SGW_DOCKER_PORT:-15002}"
export E2E_MAVEN_PORT=18085
export E2E_ADMIN_PORT=18080
export E2E_PUSH_REGISTRY_PORT=15003
export E2E_RUBYGEMS_PORT=18086
export E2E_GOMOD_PORT=18087

export E2E_PYPI_URL="${SGW_PYPI_URL:-http://localhost:${E2E_PYPI_PORT}}"
export E2E_NPM_URL="${SGW_NPM_URL:-http://localhost:${E2E_NPM_PORT}}"
export E2E_NUGET_URL="${SGW_NUGET_URL:-http://localhost:${E2E_NUGET_PORT}}"
export E2E_DOCKER_URL="${SGW_DOCKER_URL:-http://localhost:${E2E_DOCKER_PORT}}"
export E2E_MAVEN_URL="${SGW_MAVEN_URL:-http://localhost:${E2E_MAVEN_PORT}}"
export E2E_ADMIN_URL="${SGW_ADMIN_URL:-http://localhost:${E2E_ADMIN_PORT}}"
export E2E_PUSH_REGISTRY_URL="${SGW_PUSH_REGISTRY_URL:-http://localhost:${E2E_PUSH_REGISTRY_PORT}}"
export E2E_RUBYGEMS_URL="${SGW_RUBYGEMS_URL:-http://localhost:${E2E_RUBYGEMS_PORT}}"
export E2E_GOMOD_URL="${SGW_GOMOD_URL:-http://localhost:${E2E_GOMOD_PORT}}"

# Docker registry host for crane (host:port, no scheme).
# In container: shieldoo-gate:5002; on host: localhost:15002.
if [ -n "${SGW_DOCKER_URL:-}" ]; then
    # Strip http:// prefix to get host:port for crane
    export E2E_DOCKER_REGISTRY_HOST="${SGW_DOCKER_URL#http://}"
else
    export E2E_DOCKER_REGISTRY_HOST="localhost:${E2E_DOCKER_PORT}"
fi

# ---------------------------------------------------------------------------
# Proxy auth configuration
# ---------------------------------------------------------------------------
# When SGW_PROXY_AUTH_ENABLED=true, all proxy requests must include Basic Auth.
# E2E_CURL_AUTH is a bash array used with curl: curl "${E2E_CURL_AUTH[@]}" ...
# E2E_AUTH_USERINFO is "user:pass@" prefix for embedding in URLs (uv, npm).
E2E_CURL_AUTH=()
E2E_AUTH_USERINFO=""
# E2E_ADMIN_CURL_AUTH carries the global super-token as a Bearer header for the ADMIN
# API. Since the admin auth chain now fails closed whenever proxy_auth is enabled
# (proxy-auth-only mode no longer leaves the admin API open), admin calls must present
# the global token (scope "*") via Authorization: Bearer. When proxy_auth is disabled
# the array is empty and admin_curl behaves exactly like curl (admin API open in dev).
E2E_ADMIN_CURL_AUTH=()
if [ "${SGW_PROXY_AUTH_ENABLED:-false}" = "true" ] && [ -n "${SGW_PROXY_TOKEN:-}" ]; then
    E2E_CURL_AUTH=(-u "ci-bot:${SGW_PROXY_TOKEN}")
    E2E_AUTH_USERINFO="ci-bot:${SGW_PROXY_TOKEN}@"
    E2E_ADMIN_CURL_AUTH=(-H "Authorization: Bearer ${SGW_PROXY_TOKEN}")
fi

# admin_curl — curl wrapper that authenticates to the admin API with the global
# super-token when proxy_auth is enabled. Use it for every admin-API call so tests
# pass in both the open (dev) and fail-closed (proxy_auth) configurations.
admin_curl() {
    curl "${E2E_ADMIN_CURL_AUTH[@]}" "$@"
}

# auth_url "http://host:port" → "http://ci-bot:token@host:port" (when auth enabled)
auth_url() {
    local url="$1"
    if [ -n "$E2E_AUTH_USERINFO" ]; then
        echo "${url//:\/\//:\/\/${E2E_AUTH_USERINFO}}"
    else
        echo "$url"
    fi
}

# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------
log_info() {
    printf "${CYAN}[INFO]${NC}  %s\n" "$*"
}

log_pass() {
    TESTS_PASSED=$(( TESTS_PASSED + 1 ))
    printf "${GREEN}[PASS]${NC}  %s\n" "$*"
}

log_fail() {
    TESTS_FAILED=$(( TESTS_FAILED + 1 ))
    printf "${RED}[FAIL]${NC}  %s\n" "$*"
}

log_skip() {
    TESTS_SKIPPED=$(( TESTS_SKIPPED + 1 ))
    printf "${YELLOW}[SKIP]${NC}  %s\n" "$*"
}

log_section() {
    printf "\n${CYAN}=== %s ===${NC}\n" "$*"
}

# ---------------------------------------------------------------------------
# Assertion helpers
# ---------------------------------------------------------------------------

# assert_eq "description" "expected" "actual"
assert_eq() {
    local desc="$1"
    local expected="$2"
    local actual="$3"
    if [ "$expected" = "$actual" ]; then
        log_pass "$desc"
    else
        log_fail "$desc (expected='${expected}' actual='${actual}')"
    fi
}

# assert_contains "description" "needle" "haystack"
assert_contains() {
    local desc="$1"
    local needle="$2"
    local haystack="$3"
    if [[ "$haystack" == *"$needle"* ]]; then
        log_pass "$desc"
    else
        log_fail "$desc (needle='${needle}' not found in haystack)"
    fi
}

# assert_gte "description" expected actual  (actual >= expected, integers)
assert_gte() {
    local desc="$1"
    local expected="$2"
    local actual="$3"
    if [ "$actual" -ge "$expected" ] 2>/dev/null; then
        log_pass "$desc"
    else
        log_fail "$desc (expected>=${expected} actual=${actual})"
    fi
}

# assert_http_status "description" expected_status url
assert_http_status() {
    local desc="$1"
    local expected_status="$2"
    local url="$3"
    local actual_status
    actual_status=$(curl -s -o /dev/null -w "%{http_code}" "${E2E_CURL_AUTH[@]}" "$url")
    assert_eq "$desc" "$expected_status" "$actual_status"
}

# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------

# api_get path — GET from Admin API, outputs response body (fails on HTTP error)
api_get() {
    local path="$1"
    admin_curl -sf "${E2E_ADMIN_URL}${path}"
}

# api_jq path jq_filter — api_get + jq filter
api_jq() {
    local path="$1"
    local filter="$2"
    api_get "$path" | jq -r "$filter"
}

# ---------------------------------------------------------------------------
# Docker helpers
# ---------------------------------------------------------------------------

# docker_logs service_name — tail compose logs for a service
docker_logs() {
    local service="$1"
    docker compose -f "${COMPOSE_FILE}" logs "$service"
}

# ---------------------------------------------------------------------------
# Readiness check
# ---------------------------------------------------------------------------

# wait_for_ready [max_seconds] — polls /api/v1/health until 200, default 120s
wait_for_ready() {
    local max_seconds="${1:-120}"
    local interval=2
    local elapsed=0
    local health_url="${E2E_ADMIN_URL}/api/v1/health"

    log_info "Waiting for shieldoo-gate to be ready (max ${max_seconds}s)..."
    while [ "$elapsed" -lt "$max_seconds" ]; do
        if curl -sf "$health_url" > /dev/null 2>&1; then
            log_info "shieldoo-gate is ready (${elapsed}s elapsed)"
            return 0
        fi
        sleep "$interval"
        elapsed=$(( elapsed + interval ))
    done

    log_fail "shieldoo-gate did not become ready within ${max_seconds}s"
    return 1
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

# print_summary — prints pass/fail/skip counts, returns 1 if any failures
print_summary() {
    local total=$(( TESTS_PASSED + TESTS_FAILED + TESTS_SKIPPED ))
    printf "\n${CYAN}--- Test Summary ---${NC}\n"
    printf "  Total:   %d\n" "$total"
    printf "  ${GREEN}Passed:  %d${NC}\n" "$TESTS_PASSED"
    printf "  ${RED}Failed:  %d${NC}\n" "$TESTS_FAILED"
    printf "  ${YELLOW}Skipped: %d${NC}\n" "$TESTS_SKIPPED"
    printf "\n"

    if [ "$TESTS_FAILED" -gt 0 ]; then
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Database access (for integrity e2e tests)
# ---------------------------------------------------------------------------
# db_exec runs SQL against the test database.
# Only works in PostgreSQL passes (Run 2/3). Returns 1 in SQLite passes.
db_exec() {
    local sql="$1"
    if [ "${SGW_DATABASE_BACKEND:-sqlite}" = "postgres" ]; then
        PGPASSWORD=shieldoo_e2e_pass psql -h postgres -U shieldoo -d shieldoo_e2e -tAc "$sql" 2>/dev/null
    else
        return 1
    fi
}

# db_available returns 0 if the test-runner can manipulate the DB directly.
db_available() {
    [ "${SGW_DATABASE_BACKEND:-sqlite}" = "postgres" ] && db_exec "SELECT 1" >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Project helpers (ADR-023: overrides are per project)
# ---------------------------------------------------------------------------
# e2e_project_id label — prints the numeric id of the project with this label.
# Creates the project through the admin API when it does not exist yet.
# Prints nothing when the project registry is not reachable.
e2e_project_id() {
    local label="$1" pid
    pid=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects" 2>/dev/null \
        | jq -r --arg l "$label" '.projects[]? | select(.label == $l) | .id' | head -n1)
    if [ -z "$pid" ] || [ "$pid" = "null" ]; then
        pid=$(admin_curl -sf -X POST "${E2E_ADMIN_URL}/api/v1/projects" \
            -H "Content-Type: application/json" \
            -d "$(jq -n --arg l "$label" '{label:$l, display_name:$l, description:"e2e"}')" 2>/dev/null \
            | jq -r '.id // empty')
    fi
    [ "$pid" = "null" ] && pid=""
    echo "$pid"
}

# e2e_release artifact_id_urlencoded project_id — per-project release of a
# quarantined artifact. Prints the response body; empty on HTTP error.
e2e_release() {
    local id_enc="$1" pid="$2"
    admin_curl -sf -X POST "${E2E_ADMIN_URL}/api/v1/artifacts/${id_enc}/release" \
        -H "Content-Type: application/json" \
        -d "{\"project_id\":${pid}}" 2>/dev/null || echo ""
}

# ---------------------------------------------------------------------------
# Gate-decision helpers (ADR-023 isolation tests)
# ---------------------------------------------------------------------------
# A test that checks "project A is not blocked" must tell a gate refusal from
# an upstream answer: typosquat names usually do not exist upstream, so a pass
# often ends in an upstream 404. These helpers classify one request.

# e2e_unique_label prefix — a project label unique to this run.
e2e_unique_label() {
    printf '%s-%s-%s' "$1" "$(date +%s)" "$(( RANDOM % 10000 ))"
}

# e2e_gate_outcome label method url [extra curl args...] → one of:
#   gate_block   the gate refused the request: 403 with a
#                gate error body ("blocked", "quarantined",
#                "integrity_violation", "blocked by license policy"). A HEAD
#                answer has no body, so a HEAD 403 is probed once more with a
#                GET (same auth and headers): only a gate body on that GET makes
#                the HEAD a gate_block. A HEAD 403 whose GET is not a gate
#                refusal is error_403 (an upstream 403, or HEAD and GET
#                disagree, which a test must see).
#   passed_<c>   the request got past the gate; <c> is the final status. A
#                401/404/410 without a gate body is an upstream answer; 502 is
#                the gate's "upstream fetch failed" answer after its checks
#                passed (typosquat names usually have no upstream file).
#   error_<c>    no usable answer (000 timeout, 503 fail-closed, other 5xx,
#                an upstream 403, the gate's own 401 {"error":"unauthorized"}
#                for a bad proxy credential). A 410 with a gate error body is
#                error_410_gate: Go module blocks are 403, because on 404/410
#                GOPROXY=gate,direct falls through to the origin.
# An empty label sends the request without proxy auth (no project).
e2e_gate_outcome() {
    local label="$1" method="$2" url="$3" body code
    shift 3
    local auth=()
    if [ -n "$label" ]; then
        auth=(-u "${label}:${SGW_PROXY_TOKEN}")
    fi
    body=$(mktemp)
    if [ "$method" = "HEAD" ]; then
        code=$(curl -s -o "$body" -w "%{http_code}" --max-time 300 -I "${auth[@]}" "$@" "$url") || true
    else
        code=$(curl -s -o "$body" -w "%{http_code}" --max-time 300 -X "$method" "${auth[@]}" "$@" "$url") || true
    fi
    if [ "$method" = "HEAD" ] && [ "$code" = "403" ]; then
        # No body on HEAD: let a GET tell a gate refusal from an upstream 403.
        local probe
        probe=$(e2e_gate_outcome "$label" GET "$url" "$@")
        rm -f "$body"
        if [ "$probe" = "gate_block" ]; then echo "gate_block"; else echo "error_403"; fi
        return
    fi
    if [[ "$code" =~ ^(403|410)$ ]] && \
        jq -e '.error == "blocked" or .error == "quarantined" or .error == "integrity_violation" or .error == "blocked by license policy"' <"$body" >/dev/null 2>&1; then
        if [ "$code" = "403" ]; then echo "gate_block"; else echo "error_410_gate"; fi
    elif [ "$code" = "401" ] && jq -e '.error == "unauthorized"' <"$body" >/dev/null 2>&1; then
        # The gate rejected the proxy credential: the request never reached
        # the policy, so it neither passed nor was blocked by it.
        echo "error_401"
    elif [[ "$code" =~ ^(2..|3..|401|404|410|502)$ ]]; then
        echo "passed_${code}"
    else
        echo "error_${code}"
    fi
    rm -f "$body"
}

# e2e_assert_passed desc outcome — pass only when the gate let the request through.
e2e_assert_passed() {
    case "$2" in
        passed_*) log_pass "$1 (${2})" ;;
        *) log_fail "$1: expected the gate to pass, got ${2}" ;;
    esac
}

# e2e_assert_blocked desc outcome — pass only on a gate refusal.
e2e_assert_blocked() {
    if [ "$2" = "gate_block" ]; then
        log_pass "$1"
    else
        log_fail "$1: expected a gate block, got ${2}"
    fi
}

# e2e_create_override project_id ecosystem name kind [scope] [version] → override id
e2e_create_override() {
    local pid="$1" eco="$2" name="$3" kind="$4" scope="${5:-package}" version="${6:-}"
    admin_curl -sf -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
        -H "Content-Type: application/json" \
        -d "$(jq -n --argjson p "$pid" --arg e "$eco" --arg n "$name" --arg k "$kind" \
            --arg s "$scope" --arg v "$version" \
            '{project_id:$p, ecosystem:$e, name:$n, version:$v, scope:$s, kind:$k, reason:"e2e project isolation"}')" \
        2>/dev/null | jq -r '.id // empty' || true
}

# e2e_revoke_override id — revoke through DELETE /overrides/{id}; prints the HTTP status.
e2e_revoke_override() {
    admin_curl -s -o /dev/null -w "%{http_code}" -X DELETE "${E2E_ADMIN_URL}/api/v1/overrides/$1" || true
}

# e2e_urlencode string — percent-encode for a path segment (':' kept, '/' and '*' encoded).
e2e_urlencode() {
    printf '%s' "$1" | jq -sRr @uri | sed 's/%3A/:/g'
}

# e2e_artifact_field artifact_id jq_filter — read one field of GET /artifacts/{id}.
e2e_artifact_field() {
    api_jq "/api/v1/artifacts/$(e2e_urlencode "$1")" "$2" 2>/dev/null || true
}

# e2e_artifact_id_by_name ecosystem name_regex — id of the first cached
# artifact of this (possibly namespaced) ecosystem whose name matches.
e2e_artifact_id_by_name() {
    api_jq "/api/v1/artifacts?ecosystem=$1&per_page=200" \
        "[.data[] | select(.name | test(\"$2\"))][0].id // empty" 2>/dev/null || true
}

# e2e_assert_scanned_by label artifact_id scanner... — the artifact has stored
# scanner results (the adapter-injected extra-licenses row does not count),
# and one from every named scanner. An artifact row alone does not prove that
# any scanner ran.
e2e_assert_scanned_by() {
    local label="$1" id="$2" names real s
    shift 2
    if [ -z "$id" ]; then
        log_fail "${label}: no artifact id to check scanner results for"
        return
    fi
    names=$(e2e_artifact_field "$id" '[.scan_results[]?.scanner_name] | unique | join(",")')
    real=$(e2e_artifact_field "$id" '[.scan_results[]? | select(.scanner_name != "extra-licenses")] | length')
    assert_gte "${label}: ${id} has scanner results (extra-licenses excluded)" 1 "${real:-0}"
    for s in "$@"; do
        if printf ',%s,' "$names" | grep -q ",${s},"; then
            log_pass "${label}: ${id} scanned by ${s}"
        else
            log_fail "${label}: ${id} has no ${s} result (scanners: ${names:-none})"
        fi
    done
}

# e2e_audit_count event_type artifact_id [project_id] — number of audit rows.
# Reads the DB in PostgreSQL passes; otherwise the newest 200 rows of the
# audit API with this event type. Waits for the debounced audit writer.
e2e_audit_count() {
    local n
    for _ in 1 2 3 4 5; do
        sleep 1
        n=$(e2e_audit_count_now "$@")
        [ -n "$n" ] && [ "$n" -gt 0 ] 2>/dev/null && break
    done
    echo "${n:-0}"
}

# e2e_audit_count_now event_type artifact_id [project_id] — like
# e2e_audit_count but reads once, without waiting. Use it for "no such row"
# checks after a positive e2e_audit_count has already waited for the writer.
e2e_audit_count_now() {
    local event="$1" aid="$2" pid="${3:-}" n=""
    if db_available; then
        local esc="${aid//\'/\'\'}"
        if [ -n "$pid" ]; then
            n=$(db_exec "SELECT COUNT(*) FROM audit_log WHERE event_type='${event}' AND artifact_id='${esc}' AND project_id=${pid}") || true
        else
            n=$(db_exec "SELECT COUNT(*) FROM audit_log WHERE event_type='${event}' AND artifact_id='${esc}'") || true
        fi
    else
        n=$(api_get "/api/v1/audit?event_type=${event}&per_page=200" 2>/dev/null \
            | jq --arg a "$aid" --arg p "$pid" \
                '[.data[] | select(.artifact_id == $a) | select($p == "" or ((.project_id // 0) | tostring) == $p)] | length') || true
    fi
    echo "${n:-0}"
}
