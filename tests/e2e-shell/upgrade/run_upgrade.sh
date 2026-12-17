#!/usr/bin/env bash
# run_upgrade.sh — release-upgrade E2E for Shieldoo Gate (issue #403, gap G2).
#
# Starts the PREVIOUS release on an empty database, creates real data with it
# (admin API + proxy fetches), adds the legacy row shapes only old code could
# write (direct SQL), then starts an image built from this branch on the SAME
# database and checks that the schema + data migrations ran and that overrides
# and quarantines survive with the right scope. Finally the new gate is
# restarted to prove the migrations are idempotent.
#
# Usage:
#   tests/e2e-shell/upgrade/run_upgrade.sh [--backend postgres|sqlite|all] [--skip-build]
#
# Env:
#   UPG_OLD_VERSION / UPG_OLD_DIGEST  previous release (default below)
#   UPG_NEW_IMAGE                      image tag to build/use (shieldoo-gate:e2e-upgrade-new)
#   UPG_PORT_ADMIN/PYPI/NPM/NUGET/MAVEN/DOCKER  host ports (127.0.0.1, default 28080-28085)
#
# Needs: docker (compose v2), curl, jq, network access to the public registries.
# Exit code: 0 when every check passed, 1 otherwise.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${HERE}/../../.." && pwd)"
PROJECT="shieldoo-e2e-upgrade"
COMPOSE=(docker compose -p "$PROJECT" -f "${HERE}/docker-compose.upgrade.yml")

# Previous release. Bump both together: `docker buildx imagetools inspect
# ghcr.io/cloudfieldcz/shieldoo-gate:<version>` prints the index digest.
UPG_OLD_VERSION="${UPG_OLD_VERSION:-0.20.0}"
UPG_OLD_DIGEST="${UPG_OLD_DIGEST:-sha256:6efb72d01e911a54ee18770d19f0d534b52a9785617faedc00ba960b056d1fe4}"
export UPG_OLD_IMAGE="ghcr.io/cloudfieldcz/shieldoo-gate:${UPG_OLD_VERSION}@${UPG_OLD_DIGEST}"
export UPG_NEW_IMAGE="${UPG_NEW_IMAGE:-shieldoo-gate:e2e-upgrade-new}"
export UPG_PORT_ADMIN="${UPG_PORT_ADMIN:-28080}"
export UPG_PORT_PYPI="${UPG_PORT_PYPI:-28081}"
export UPG_PORT_NPM="${UPG_PORT_NPM:-28082}"
export UPG_PORT_NUGET="${UPG_PORT_NUGET:-28083}"
export UPG_PORT_MAVEN="${UPG_PORT_MAVEN:-28084}"
export UPG_PORT_DOCKER="${UPG_PORT_DOCKER:-28085}"
SGW_PROXY_TOKEN="upg-$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 32)"
export SGW_PROXY_TOKEN

ADMIN="http://127.0.0.1:${UPG_PORT_ADMIN}/api/v1"
PYPI="http://127.0.0.1:${UPG_PORT_PYPI}"
NPM="http://127.0.0.1:${UPG_PORT_NPM}"
NUGET="http://127.0.0.1:${UPG_PORT_NUGET}"
MAVEN="http://127.0.0.1:${UPG_PORT_MAVEN}"
DOCKER="http://127.0.0.1:${UPG_PORT_DOCKER}"
DOCKER_ACCEPT="Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"

BACKENDS="all"
SKIP_BUILD=0
while [ $# -gt 0 ]; do
    case "$1" in
        --backend) BACKENDS="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        -h|--help) sed -n 2,20p "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
case "$BACKENDS" in
    all) BACKENDS="postgres sqlite" ;;
    postgres|sqlite) ;;
    *) echo "--backend must be postgres, sqlite or all" >&2; exit 2 ;;
esac

PASS=0
FAIL=0
FAILED=()
BACKEND=""
WORK="$(mktemp -d)"

cleanup() {
    "${COMPOSE[@]}" --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
log()  { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
section() { printf '\n=== [%s] %s ===\n' "$BACKEND" "$*"; }
pass() { PASS=$((PASS + 1)); printf 'PASS [%s] %s\n' "$BACKEND" "$1"; }
fail() { FAIL=$((FAIL + 1)); FAILED+=("[$BACKEND] $1"); printf 'FAIL [%s] %s\n' "$BACKEND" "$1"; }

assert_eq() { # desc expected actual
    if [ "$2" = "$3" ]; then
        pass "$1"
    elif [[ "$2" =~ ^[0-9]{3}$ ]] && [ -s "${WORK}/last.json" ]; then
        fail "$1: expected '$2', got '$3' ($(head -c 300 "${WORK}/last.json"))"
    else
        fail "$1: expected '$2', got '$3'"
    fi
}
assert_ne() { # desc unexpected actual
    if [ "$2" != "$3" ]; then pass "$1"; else fail "$1: did not expect '$3'"; fi
}
assert_like() { # desc pattern(glob) actual
    # shellcheck disable=SC2053
    if [[ "$3" == $2 ]]; then pass "$1"; else fail "$1: '$3' does not match '$2'"; fi
}

# ---------------------------------------------------------------------------
# Database access (psql in the postgres container / python sqlite3 helper)
# ---------------------------------------------------------------------------
# sql "statements" — runs the SQL; prints the rows of the last statement,
# columns joined by '|'. Statements must end with ";" at the end of a line.
sql() {
    if [ "$BACKEND" = "postgres" ]; then
        printf '%s\n' "$1" | "${COMPOSE[@]}" exec -T postgres \
            psql -U shieldoo -d shieldoo_upgrade -X -q -tA -v ON_ERROR_STOP=1 -f -
    else
        printf '%s\n' "$1" | "${COMPOSE[@]}" --profile tools run --rm -T sqlite
    fi
}
# q "SELECT ..." — single query, output trimmed.
q() {
    local out
    if out=$(sql "$1;" 2>"${WORK}/q.err"); then
        printf '%s\n' "$out" | sed -e 's/[[:space:]]*$//' -e '/^$/d'
    else
        echo "SQLERR: $(tail -n 3 "${WORK}/q.err" | tr '\n' ' ')"
    fi
}

# ---------------------------------------------------------------------------
# API / proxy helpers
# ---------------------------------------------------------------------------
api() { # method path [json]
    local m="$1" p="$2" d="${3:-}"
    if [ -n "$d" ]; then
        curl -s -X "$m" -H "Authorization: Bearer ${SGW_PROXY_TOKEN}" -H 'Content-Type: application/json' \
            --data "$d" "${ADMIN}${p}"
    else
        curl -s -X "$m" -H "Authorization: Bearer ${SGW_PROXY_TOKEN}" "${ADMIN}${p}"
    fi
}
api_code() { # method path [json] -> HTTP status
    local m="$1" p="$2" d="${3:-}" extra=()
    [ -n "$d" ] && extra=(--data "$d")
    rm -f "${WORK}/last.json"
    curl -s -o "${WORK}/last.json" -w '%{http_code}' -X "$m" -H "Authorization: Bearer ${SGW_PROXY_TOKEN}" \
        -H 'Content-Type: application/json' ${extra[@]+"${extra[@]}"} "${ADMIN}${p}"
}
urlenc() { printf '%s' "$1" | jq -sRr @uri | sed 's/%3A/:/g'; }

project_id() { api GET /projects | jq -r --arg l "$1" '.projects[]? | select(.label == $l) | .id' | head -n1; }
create_project() {
    api POST /projects "$(jq -nc --arg l "$1" '{label:$l, display_name:$l, description:"upgrade e2e"}')" >/dev/null
    project_id "$1"
}
# project_override pid eco name kind scope version reason [expires_at] -> HTTP status
project_override() {
    local body
    body=$(jq -nc --arg e "$2" --arg n "$3" --arg k "$4" --arg s "$5" --arg v "$6" --arg r "$7" --arg x "${8:-}" \
        '{ecosystem:$e, name:$n, kind:$k, scope:$s, version:$v, reason:$r} + (if $x == "" then {} else {expires_at:$x} end)')
    api_code POST "/projects/$1/overrides" "$body"
}

# outcome label url -> gate_block | passed_<code> | error_<code>
# gate_block: 403/410 with a gate error body. passed_*: the gate let the
# request through (2xx/3xx, or an upstream 404/401/410, or the gate's 502
# "upstream fetch failed" after its checks). A gate 401 {"error":"unauthorized"}
# rejected the proxy credential before any policy check: error_401, a failure
# (same rule as e2e_gate_outcome in tests/e2e-shell/helpers.sh).
outcome() {
    local body code
    body="${WORK}/body"
    local label="$1" url="$2"
    shift 2
    code=$(curl -s -o "$body" -w '%{http_code}' --max-time 180 -u "${label}:${SGW_PROXY_TOKEN}" "$@" "$url") || true
    if { [ "$code" = "403" ] || [ "$code" = "410" ]; } && \
        jq -e '.error == "blocked" or .error == "quarantined" or .error == "integrity_violation" or .error == "blocked by license policy"' <"$body" >/dev/null 2>&1; then
        echo gate_block
    elif [ "$code" = "401" ] && jq -e '.error == "unauthorized"' <"$body" >/dev/null 2>&1; then
        echo error_401
    elif [[ "$code" =~ ^(2..|3..|401|404|410|502)$ ]]; then
        echo "passed_${code}"
    else
        echo "error_${code}:$(head -c 200 "$body" | tr -d '\n')"
    fi
}
expect_block() { # desc label url [curl args...]
    local d="$1"; shift
    local o; o=$(outcome "$@")
    if [ "$o" = gate_block ]; then pass "$d"; else fail "$d: expected a gate block, got $o"; fi
}
expect_pass() { # desc label url [curl args...]
    local d="$1"; shift
    local o; o=$(outcome "$@")
    case "$o" in passed_*) pass "$d ($o)" ;; *) fail "$d: expected the gate to pass, got $o" ;; esac
}
fetch_ok() { # desc label url [curl args...] — real download through the gate must return 200
    local d="$1" label="$2" url="$3" code
    shift 3
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 180 -u "${label}:${SGW_PROXY_TOKEN}" "$@" "$url") || true
    if [ "$code" = 200 ]; then pass "$d"; else fail "$d: HTTP $code"; return 1; fi
}

# Test URLs (small, long-lived public packages).
U_NPM_TYPO_AXOIS="${NPM}/axois"
U_NPM_TYPO_EXPRESSS="${NPM}/expresss"
U_NPM_TYPO_CHALKK="${NPM}/chalkk"
U_NPM_TYPO_MOMNET="${NPM}/momnet"
U_NPM_ISNUMBER="${NPM}/is-number/-/is-number-7.0.0.tgz"
U_NPM_ISAACS="${NPM}/@isaacs/string-locale-compare/-/string-locale-compare-1.1.0.tgz"
U_NPM_TOOTALLNATE="${NPM}/@tootallnate/once/-/once-2.0.0.tgz"
U_PYPI_SIX="${PYPI}/packages/source/s/six/six-1.16.0.tar.gz"
U_PYPI_TYPO_REQEUSTS="${PYPI}/packages/reqeusts/reqeusts-1.0.0.tar.gz"
U_MAVEN_HAMCREST="${MAVEN}/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar"
U_MAVEN_HAMCREST_SRC="${MAVEN}/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3-sources.jar"
U_NPM_ISARRAY="${NPM}/isarray/-/isarray-2.0.5.tgz"
U_DOCKER_HELLO="${DOCKER}/v2/library/hello-world/manifests/latest"
U_DOCKER_BUSYBOX="${DOCKER}/v2/library/busybox/manifests/1.36.1"
U_NUGET_PLATFORMS="${NUGET}/v3-flatcontainer/microsoft.netcore.platforms/1.1.0/microsoft.netcore.platforms.1.1.0.nupkg"

# Artifact ids before / after the upgrade.
ID_NPM_ISAACS_OLD="npm:isaacs_string-locale-compare:1.1.0"
ID_NPM_ISAACS_NEW="npm:_6_isaacs_string-locale-compare:1.1.0"
ID_NPM_TOOT_OLD="npm:tootallnate_once:2.0.0"
ID_NPM_TOOT_NEW="npm:_11_tootallnate_once:2.0.0"
ID_MAVEN_GAV="maven:org.hamcrest:hamcrest-core:1.3"
ID_MAVEN_FILE="maven:org.hamcrest:hamcrest-core:1.3:hamcrest-core-1.3.jar"
ID_NUGET_CANON="nuget:microsoft.netcore.platforms:1.1.0"
ID_NUGET_LEGACY="nuget:Microsoft.NETCore.Platforms:1.1.0"
ID_NPM_ISARRAY="npm:isarray:2.0.5"
ID_DOCKER_HELLO_OLD="docker:docker_io_library_hello-world:latest"
# SQL migration 046: cached extra-index (namespaced ecosystem) artifacts.
ID_XI_BARE="npm__corp:upg-corp-bare:1.0.0"            # CLEAN, no scan result -> queued
ID_XI_LICENSES="pypi__corp:upg_corp_lic:1.0"          # SUSPICIOUS, only extra-licenses -> queued
ID_XI_SCANNED="npm__corp:upg-corp-scanned:1.0.0"      # CLEAN, has a guarddog result -> unchanged
ID_XI_HARD="npm__corp:upg-corp-hard:1.0.0"            # hard quarantine -> unchanged
ID_XI_SOFT="npm__corp:upg-corp-soft:1.0.0"            # unmarked scanner verdict (044 marks soft), no scan result -> queued
ID_XI_SOFT_SCANNED="npm__corp:upg-corp-soft-scanned:1.0.0"  # same, with a guarddog result -> stays soft
ID_BASE_BARE="npm:upg-public-bare:1.0.0"              # base ecosystem, no scan result -> unchanged
ID_DOCKER_HELLO_NEW="docker:_pull_docker.io_slibrary_shello-world:latest"
ID_DOCKER_BUSYBOX_OLD="docker:docker_io_library_busybox:1.36.1"
ID_DOCKER_BUSYBOX_NEW="docker:_pull_docker.io_slibrary_sbusybox:1.36.1"
# upgteam_a/app and upgteam/a_app collide on the legacy name docker_io_upgteam_a_app.
DOCKER_COLL_LEGACY="docker_io_upgteam_a_app"
DOCKER_COLL_A="_pull_docker.io_supgteam_ua_sapp"
DOCKER_COLL_B="_pull_docker.io_supgteam_sa_uapp"
ID_PYPI_SIX="pypi:six:1.16.0:six-1.16.0.tar.gz"
STALE_REASON="license policy: GPL-3.0-only is blocked"
SOFT_SCANNER_REASON="guarddog: suspicious install hook"

# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------
wait_healthy() { # service
    if "${COMPOSE[@]}" up -d --wait --wait-timeout 180 "$1" >"${WORK}/up.log" 2>&1; then
        return 0
    fi
    cat "${WORK}/up.log"
    "${COMPOSE[@]}" logs --no-color --tail 60 "$1" || true
    return 1
}

start_postgres() {
    "${COMPOSE[@]}" up -d --wait --wait-timeout 120 postgres >/dev/null 2>&1
}

# ---------------------------------------------------------------------------
# Phase 1: real data through the previous release
# ---------------------------------------------------------------------------
seed_with_old_gate() {
    section "seed with v${UPG_OLD_VERSION} (admin API + proxy)"
    P_ALPHA=$(create_project alpha)
    P_BETA=$(create_project beta)
    P_DEFAULT=$(project_id default)
    if [ -z "$P_ALPHA" ] || [ -z "$P_BETA" ] || [ -z "$P_DEFAULT" ]; then
        fail "old gate: create projects alpha/beta (got '${P_ALPHA}' '${P_BETA}' '${P_DEFAULT}')"
        return 1
    fi
    pass "old gate: projects default=${P_DEFAULT} alpha=${P_ALPHA} beta=${P_BETA}"

    # Real fetches: cached CLEAN artifacts under the old ID schemes.
    fetch_ok "old gate: npm is-number fetched" alpha "$U_NPM_ISNUMBER"
    fetch_ok "old gate: npm @isaacs/string-locale-compare fetched (legacy scoped ID)" alpha "$U_NPM_ISAACS"
    fetch_ok "old gate: npm @tootallnate/once fetched (legacy scoped ID)" alpha "$U_NPM_TOOTALLNATE"
    fetch_ok "old gate: pypi six sdist fetched" alpha "$U_PYPI_SIX"
    fetch_ok "old gate: npm isarray fetched" alpha "$U_NPM_ISARRAY"
    fetch_ok "old gate: docker hello-world:latest manifest pulled (legacy pull-through ID)" alpha "$U_DOCKER_HELLO" -H "$DOCKER_ACCEPT"
    fetch_ok "old gate: docker busybox:1.36.1 manifest pulled (legacy pull-through ID)" alpha "$U_DOCKER_BUSYBOX" -H "$DOCKER_ACCEPT"
    fetch_ok "old gate: maven hamcrest-core jar fetched (GAV ID)" alpha "$U_MAVEN_HAMCREST"
    fetch_ok "old gate: nuget microsoft.netcore.platforms fetched" alpha "$U_NUGET_PLATFORMS"
    # Typosquat pre-scan: writes a QUARANTINED placeholder row with a legacy
    # (unmarked) typosquat reason for migration 044 to mark soft.
    expect_block "old gate: npm 'axois' typosquat-blocked" beta "$U_NPM_TYPO_AXOIS"
    expect_block "old gate: pypi 'reqeusts' typosquat-blocked" alpha "$U_PYPI_TYPO_REQEUSTS"

    assert_eq "old gate: artifact rows under legacy IDs" "6" \
        "$(q "SELECT COUNT(*) FROM artifacts WHERE id IN ('${ID_NPM_ISAACS_OLD}', '${ID_NPM_TOOT_OLD}', '${ID_MAVEN_GAV}', '${ID_NUGET_CANON}', '${ID_DOCKER_HELLO_OLD}', '${ID_DOCKER_BUSYBOX_OLD}')")"

    # Overrides with the old semantics (own DENY > own ALLOW > global ALLOW).
    local c oid
    c=$(api_code POST /overrides '{"ecosystem":"npm","name":"axois","scope":"package","reason":"global allow axois"}')
    assert_eq "old gate: global ALLOW npm axois" "201" "$c"
    assert_eq "old gate: beta DENY npm axois" "201" "$(project_override "$P_BETA" npm axois deny package '' 'beta deny axois')"
    assert_eq "old gate: beta DENY npm is-number" "201" "$(project_override "$P_BETA" npm is-number deny package '' 'beta deny is-number')"
    assert_eq "old gate: alpha ALLOW npm momnet (expires in 2 days)" "201" \
        "$(project_override "$P_ALPHA" npm momnet allow package '' 'alpha allow momnet 2d' "$(date -u -v+2d +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+2 days' +%Y-%m-%dT%H:%M:%SZ)")"
    assert_eq "old gate: alpha ALLOW npm chalkk (already expired)" "201" \
        "$(project_override "$P_ALPHA" npm chalkk allow package '' 'alpha allow chalkk expired' '2026-01-01T00:00:00Z')"
    assert_eq "old gate: alpha ALLOW npm expresss" "201" "$(project_override "$P_ALPHA" npm expresss allow package '' 'alpha allow expresss')"
    oid=$(q "SELECT id FROM policy_overrides WHERE project_id = ${P_ALPHA} AND name = 'expresss'")
    assert_eq "old gate: revoke alpha ALLOW expresss" "200" "$(api_code POST "/projects/${P_ALPHA}/overrides/${oid}/revoke" '{"reason":"revoked before upgrade"}')"
    # Non-canonical names: the old project-override endpoint stored them as typed.
    assert_eq "old gate: alpha ALLOW pypi 'Reqeusts' (non-canonical)" "201" \
        "$(project_override "$P_ALPHA" pypi Reqeusts allow package '' 'alpha allow Reqeusts')"
    assert_eq "old gate: alpha ALLOW pypi 'PyYAML' (non-canonical)" "201" \
        "$(project_override "$P_ALPHA" pypi PyYAML allow package '' 'alpha allow PyYAML')"
    assert_eq "old gate: alpha ALLOW pypi 'pyyaml' (canonical twin)" "201" \
        "$(project_override "$P_ALPHA" pypi pyyaml allow package '' 'alpha allow pyyaml')"
    assert_eq "old gate: alpha ALLOW nuget 'Corp.Lib' 1.0.0-RC1" "201" \
        "$(project_override "$P_ALPHA" nuget Corp.Lib allow version 1.0.0-RC1 'alpha allow Corp.Lib RC1')"
    assert_eq "old gate: alpha ALLOW nuget 'corp.lib' 1.0.0-rc1 (canonical twin)" "201" \
        "$(project_override "$P_ALPHA" nuget corp.lib allow version 1.0.0-rc1 'alpha allow corp.lib rc1')"
    # Docker override on a legacy pull-through name (the old API took it as typed).
    assert_eq "old gate: alpha ALLOW docker 'docker_io_library_hello-world' (legacy name)" "201" \
        "$(project_override "$P_ALPHA" docker docker_io_library_hello-world allow package '' 'alpha allow legacy hello-world')"
    # Legacy scoped npm override: the old artifact endpoint took the name from
    # the ID segment ("isaacs_string-locale-compare"), a global ALLOW.
    c=$(api_code POST "/artifacts/$(urlenc "$ID_NPM_ISAACS_OLD")/override" '{"scope":"package","reason":"legacy scoped allow"}')
    assert_eq "old gate: artifact override on legacy scoped npm ID" "201" "$c"

    # Manual (hard) quarantines.
    assert_eq "old gate: manual quarantine maven GAV" "200" "$(api_code POST "/artifacts/$(urlenc "$ID_MAVEN_GAV")/quarantine")"
    assert_eq "old gate: manual quarantine docker busybox:1.36.1" "200" "$(api_code POST "/artifacts/$(urlenc "$ID_DOCKER_BUSYBOX_OLD")/quarantine")"
    assert_eq "old gate: manual quarantine scoped npm @tootallnate/once" "200" "$(api_code POST "/artifacts/$(urlenc "$ID_NPM_TOOT_OLD")/quarantine")"
    # Legacy manual quarantine with a NULL reason: the v0.20.0 endpoint inserts
    # (artifact_id, status, quarantined_at) when the artifact has no status row
    # yet (044's comment: "legacy rows have an empty or NULL reason").
    q "DELETE FROM artifact_status WHERE artifact_id = '${ID_NPM_ISARRAY}'" >/dev/null
    assert_eq "old gate: manual quarantine of a status-less artifact (npm isarray)" "200" "$(api_code POST "/artifacts/$(urlenc "$ID_NPM_ISARRAY")/quarantine")"
    assert_eq "old gate: that quarantine has a NULL reason" "QUARANTINED|1" \
        "$(q "SELECT status || '|' || CASE WHEN quarantine_reason IS NULL THEN 1 ELSE 0 END FROM artifact_status WHERE artifact_id = '${ID_NPM_ISARRAY}'")"

    # Vulnerability component + CVE ignores with a +14:00 expiry (migration 046
    # rewrites those to UTC on SQLite). CVE-2099-0001 expires 60 s from now.
    local sbom run comp
    sbom='{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"urllib3","version":"1.26.0","purl":"pkg:pypi/urllib3@1.26.0"}]}'
    run=$(curl -s -X POST -H "Authorization: Bearer ${SGW_PROXY_TOKEN}" -H 'Content-Type: application/vnd.cyclonedx+json' \
        --data "$sbom" "${ADMIN}/projects/alpha/components/upgrade-api/scans")
    comp=$(jq -r '.component_id // empty' <<<"$run")
    SCAN_RUN_ID=$(jq -r '.scan_run_id // empty' <<<"$run")
    COMPONENT_ID="$comp"
    if [ -n "$comp" ]; then pass "old gate: SBOM upload created component ${comp}"; else fail "old gate: SBOM upload: $run"; fi
    local s14 l14
    s14=$(TZ=Etc/GMT-14 date -v+60S +%Y-%m-%dT%H:%M:%S+14:00 2>/dev/null || TZ=Etc/GMT-14 date -d '+60 seconds' +%Y-%m-%dT%H:%M:%S+14:00)
    l14=$(TZ=Etc/GMT-14 date -v+30d +%Y-%m-%dT%H:%M:%S+14:00 2>/dev/null || TZ=Etc/GMT-14 date -d '+30 days' +%Y-%m-%dT%H:%M:%S+14:00)
    # Seconds may tick between the UTC and +14 renderings; re-derive UTC from the +14 value.
    IGN_SHORT_UTC=$(jq -nr --arg t "$s14" '$t | sub("\\+14:00$"; "Z") | fromdateiso8601 - 50400 | todateiso8601')
    IGN_LONG_UTC=$(jq -nr --arg t "$l14" '$t | sub("\\+14:00$"; "Z") | fromdateiso8601 - 50400 | todateiso8601')
    IGN_SHORT_EPOCH=$(jq -nr --arg t "$IGN_SHORT_UTC" '$t | fromdateiso8601')
    local ign
    ign=$(jq -nc --arg x "$s14" '{cve_id:"CVE-2099-0001", package_name:"urllib3", reason:"upgrade e2e short", expires_at:$x}')
    assert_eq "old gate: CVE ignore (+14:00, expires in 60 s)" "201" "$(api_code POST "/vulnerabilities/components/${comp}/ignores" "$ign")"
    ign=$(jq -nc --arg x "$l14" '{cve_id:"CVE-2099-0002", package_name:"urllib3", reason:"upgrade e2e long", expires_at:$x}')
    assert_eq "old gate: CVE ignore (+14:00, expires in 30 days)" "201" "$(api_code POST "/vulnerabilities/components/${comp}/ignores" "$ign")"

    # Baseline behaviour of the old release.
    section "baseline behaviour of v${UPG_OLD_VERSION}"
    expect_pass  "old gate: alpha gets npm axois (global ALLOW)" alpha "$U_NPM_TYPO_AXOIS"
    expect_block "old gate: beta blocked on npm axois (own DENY beats global ALLOW)" beta "$U_NPM_TYPO_AXOIS"
    expect_block "old gate: alpha blocked on pypi reqeusts (non-canonical override never matched)" alpha "$U_PYPI_TYPO_REQEUSTS"
    expect_block "old gate: beta blocked on is-number (DENY)" beta "$U_NPM_ISNUMBER"
    expect_pass  "old gate: alpha gets is-number" alpha "$U_NPM_ISNUMBER"
    # No proxy fetch of the quarantined Maven jar here: v0.20.0 serves a
    # manually quarantined Maven artifact on the next cache hit and resets its
    # status to CLEAN (see the report of #403) — that would erase the seed.
    assert_eq "old gate: maven GAV row is QUARANTINED" "QUARANTINED" \
        "$(q "SELECT status FROM artifact_status WHERE artifact_id = '${ID_MAVEN_GAV}'")"

    sleep 3 # let the debounced audit / usage writers flush
}

# ---------------------------------------------------------------------------
# Phase 2: legacy row shapes only old code wrote (direct SQL, gate stopped)
# ---------------------------------------------------------------------------
seed_legacy_sql() {
    section "seed legacy row shapes (direct SQL)"
    local now
    now=$(date -u '+%Y-%m-%d %H:%M:%S+00:00')
    if sql "
-- 044: legacy soft scanner verdict on a cached artifact (unmarked reason).
UPDATE artifact_status SET status = 'QUARANTINED', quarantine_reason = '${SOFT_SCANNER_REASON}', quarantined_at = '${now}'
 WHERE artifact_id = '${ID_PYPI_SIX}';
INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
VALUES ('${ID_PYPI_SIX}', '${now}', 'guarddog', 'legacy', 'SUSPICIOUS', 0.9, '[]', 1);
-- 044: manual (hard) quarantine that kept a stale license reason (pre-ADR-023
-- endpoint left quarantine_reason as it was). Must stay hard.
UPDATE artifact_status SET quarantine_reason = '${STALE_REASON}' WHERE artifact_id = '${ID_MAVEN_GAV}';
-- 049: the request spelling the old NuGet adapter keyed on, manually quarantined.
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
SELECT '${ID_NUGET_LEGACY}', ecosystem, 'Microsoft.NETCore.Platforms', version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, ''
  FROM artifacts WHERE id = '${ID_NUGET_CANON}';
INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('${ID_NUGET_LEGACY}', 'QUARANTINED', '', '${now}');
INSERT INTO audit_log (ts, event_type, artifact_id, reason, user_email)
VALUES ('${now}', 'QUARANTINED', '${ID_NUGET_LEGACY}', 'manual quarantine via API', 'upgrade-e2e');
-- 050: internal (pushed) Docker repositories under the legacy safe name.
-- upg_a/app and upg/a_app collide on _internal_upg_a_app.
INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('', 'upg/solo', TRUE, '${now}', FALSE);
INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('', 'upg_a/app', TRUE, '${now}', FALSE);
INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('', 'upg/a_app', TRUE, '${now}', FALSE);
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('docker:_internal_upg_solo:1.0', 'docker', '_internal_upg_solo', '1.0', '', 'aa', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status, quarantined_at) VALUES ('docker:_internal_upg_solo:1.0', 'QUARANTINED', '${now}');
INSERT INTO docker_tags (repo_id, tag, manifest_digest, artifact_id, created_at, updated_at)
SELECT id, '1.0', 'sha256:upgsolo', 'docker:_internal_upg_solo:1.0', '${now}', '${now}' FROM docker_repositories WHERE name = 'upg/solo';
INSERT INTO docker_blob_refs (repo_id, blob_digest, manifest_artifact_id, created_at)
SELECT id, 'sha256:upgsololayer', 'docker:_internal_upg_solo:1.0', '${now}' FROM docker_repositories WHERE name = 'upg/solo';
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('docker:_internal_upg_a_app:1.0', 'docker', '_internal_upg_a_app', '1.0', '', 'bb', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status) VALUES ('docker:_internal_upg_a_app:1.0', 'CLEAN');
INSERT INTO docker_tags (repo_id, tag, manifest_digest, artifact_id, created_at, updated_at)
SELECT id, '1.0', 'sha256:upgowned', 'docker:_internal_upg_a_app:1.0', '${now}', '${now}' FROM docker_repositories WHERE name = 'upg_a/app';
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('docker:_internal_upg_a_app:2.0', 'docker', '_internal_upg_a_app', '2.0', '', 'cc', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
VALUES ('docker:_internal_upg_a_app:2.0', 'QUARANTINED', 'suspicious verdict from scanner', '${now}');
INSERT INTO docker_tags (repo_id, tag, manifest_digest, artifact_id, created_at, updated_at)
SELECT id, '2.0', 'sha256:upgshared', 'docker:_internal_upg_a_app:2.0', '${now}', '${now}' FROM docker_repositories WHERE name IN ('upg_a/app', 'upg/a_app');
INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
VALUES ('docker', '_internal_upg_a_app', '', 'package', ${P_ALPHA}, 'deny', 'alpha deny legacy docker', 'upgrade-e2e', '${now}', FALSE);
INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
VALUES ('docker', '_internal_upg_solo', '', 'package', ${P_ALPHA}, 'allow', 'alpha allow legacy docker', 'upgrade-e2e', '${now}', FALSE);
-- 051: two pull-through repositories that shared one legacy ID
-- (upgteam_a/app vs upgteam/a_app -> docker_io_upgteam_a_app), a legacy
-- (unmarked) soft quarantine on the shared tag, and a DENY + ALLOW on the
-- shared legacy name.
INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('docker.io', 'upgteam_a/app', FALSE, '${now}', FALSE);
INSERT INTO docker_repositories (registry, name, is_internal, created_at, sync_enabled) VALUES ('docker.io', 'upgteam/a_app', FALSE, '${now}', FALSE);
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('docker:${DOCKER_COLL_LEGACY}:latest', 'docker', '${DOCKER_COLL_LEGACY}', 'latest', 'https://registry-1.docker.io/v2/upgteam_a/app/manifests/latest', 'dd', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
VALUES ('docker:${DOCKER_COLL_LEGACY}:latest', 'QUARANTINED', 'suspicious verdict from scanner', '${now}');
INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
VALUES ('docker', '${DOCKER_COLL_LEGACY}', '', 'package', ${P_ALPHA}, 'deny', 'alpha deny shared legacy name', 'upgrade-e2e', '${now}', FALSE);
INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, revoked)
VALUES ('docker', '${DOCKER_COLL_LEGACY}', '', 'package', ${P_ALPHA}, 'allow', 'alpha allow shared legacy name', 'upgrade-e2e', '${now}', FALSE);
-- SQL 046: extra-index artifacts cached before scanners matched the base ecosystem.
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('${ID_XI_BARE}', 'npm__corp', 'upg-corp-bare', '1.0.0', '', 'x1', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status) VALUES ('${ID_XI_BARE}', 'CLEAN');
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('${ID_XI_LICENSES}', 'pypi__corp', 'upg_corp_lic', '1.0', '', 'x2', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status) VALUES ('${ID_XI_LICENSES}', 'SUSPICIOUS');
INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
VALUES ('${ID_XI_LICENSES}', '${now}', 'extra-licenses', 'legacy', 'CLEAN', 1.0, '[]', 0);
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('${ID_XI_SCANNED}', 'npm__corp', 'upg-corp-scanned', '1.0.0', '', 'x3', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status) VALUES ('${ID_XI_SCANNED}', 'CLEAN');
INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
VALUES ('${ID_XI_SCANNED}', '${now}', 'guarddog', 'legacy', 'CLEAN', 1.0, '[]', 1);
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('${ID_XI_HARD}', 'npm__corp', 'upg-corp-hard', '1.0.0', '', 'x4', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('${ID_XI_HARD}', 'QUARANTINED', '', '${now}');
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('${ID_XI_SOFT}', 'npm__corp', 'upg-corp-soft', '1.0.0', '', 'x6', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('${ID_XI_SOFT}', 'QUARANTINED', 'suspicious verdict from scanner', '${now}');
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('${ID_XI_SOFT_SCANNED}', 'npm__corp', 'upg-corp-soft-scanned', '1.0.0', '', 'x7', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at) VALUES ('${ID_XI_SOFT_SCANNED}', 'QUARANTINED', 'suspicious verdict from scanner', '${now}');
INSERT INTO scan_results (artifact_id, scanned_at, scanner_name, scanner_version, verdict, confidence, findings_json, duration_ms)
VALUES ('${ID_XI_SOFT_SCANNED}', '${now}', 'guarddog', 'legacy', 'SUSPICIOUS', 0.9, '[]', 1);
-- SQL 046: base-keyed tag history of a private npm package (deleted) and of a
-- public-only package (kept).
INSERT INTO tag_digest_history (ecosystem, name, tag_or_version, digest, first_seen_at) VALUES ('npm', 'upg-corp-bare', '1.0.0', 'sha256:upgprivhist', '${now}');
INSERT INTO tag_digest_history (ecosystem, name, tag_or_version, digest, first_seen_at) VALUES ('npm', 'upg-public-bare', '1.0.0', 'sha256:upgpubhist', '${now}');
INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
VALUES ('${ID_BASE_BARE}', 'npm', 'upg-public-bare', '1.0.0', '', 'x5', 1, '${now}', '${now}', '');
INSERT INTO artifact_status (artifact_id, status) VALUES ('${ID_BASE_BARE}', 'CLEAN');
-- 042: a historical run with a new CRITICAL must not be mailed after the upgrade.
UPDATE scan_runs SET new_critical_count = 1 WHERE id = ${SCAN_RUN_ID:-0};
" >"${WORK}/seed.out" 2>&1; then
        pass "legacy SQL seed applied"
    else
        fail "legacy SQL seed: $(cat "${WORK}/seed.out")"
        return 1
    fi
    if [ "$BACKEND" = sqlite ]; then
        assert_like "sqlite: CVE ignore expiry stored with the +14:00 offset before the upgrade" "*+14:00" \
            "$(q "SELECT CAST(expires_at AS TEXT) FROM cve_ignores WHERE cve_id = 'CVE-2099-0002'")"
    fi
}

# ---------------------------------------------------------------------------
# Phase 3: checks after the upgrade
# ---------------------------------------------------------------------------
check_migrations_recorded() {
    section "schema_migrations / data_migrations"
    local v
    for v in 41 42 43 44 45 46 47; do
        assert_eq "schema_migrations has ${v}" "1" "$(q "SELECT COUNT(*) FROM schema_migrations WHERE version = ${v}")"
    done
    assert_eq "schema_migrations: nothing above the newest file" "47" "$(q "SELECT MAX(version) FROM schema_migrations")"
    local m
    for m in 024_pypi_canonical_names 025_override_canonical_names 045_override_unique_index_canonical_name \
             046_cve_ignore_expiry_utc 047_maven_artifact_file_ids 048_npm_scoped_artifact_ids \
             049_nuget_canonical_artifact_ids 050_docker_internal_artifact_ids \
             051_docker_upstream_artifact_ids; do
        assert_eq "data_migrations has ${m}" "1" "$(q "SELECT COUNT(*) FROM data_migrations WHERE name = '${m}'")"
    done
    assert_eq "024 not re-run (applied by v${UPG_OLD_VERSION}, kept its timestamp)" "1" \
        "$(q "SELECT COUNT(*) FROM data_migrations d WHERE d.name = '024_pypi_canonical_names' AND d.applied_at < (SELECT applied_at FROM data_migrations WHERE name = '025_override_canonical_names')")"
    for t in project_notification_recipients scan_run_notifications component_packages docker_blob_uploads; do
        assert_eq "table ${t} exists (SQL 042-045)" "0" "$(q "SELECT COUNT(*) FROM ${t} WHERE 1 = 0")"
    done
}

check_override_rows() {
    section "overrides: rows (041, 025/045, 048, 050)"
    local marker="(auto-added to this project by migration 041)"
    assert_eq "041: global ALLOW axois copied into default/alpha/beta" "3" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'npm' AND name = 'axois' AND kind = 'allow' AND revoked = FALSE AND project_id IN (${P_DEFAULT}, ${P_ALPHA}, ${P_BETA}) AND reason = 'global allow axois ${marker}'")"
    assert_eq "041: no active global override left" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NULL AND revoked = FALSE")"
    assert_eq "041: global rows revoked with the migration suffix" "2" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NULL AND revoked = TRUE AND reason LIKE '%(revoked by migration 041: overrides are per project now)'")"
    assert_eq "041: beta DENY axois untouched" "1" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${P_BETA} AND name = 'axois' AND kind = 'deny' AND revoked = FALSE AND reason = 'beta deny axois'")"
    assert_eq "041: DENY rows never copied (is-number only in beta)" "1" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE name = 'is-number' AND kind = 'deny'")"
    assert_eq "041: alpha's momnet ALLOW copied into default and beta" "2" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE name = 'momnet' AND project_id IN (${P_DEFAULT}, ${P_BETA}) AND revoked = FALSE AND reason = 'alpha allow momnet 2d ${marker}'")"
    assert_eq "041: momnet copies keep the source's expiry" "1" \
        "$(q "SELECT COUNT(DISTINCT CAST(expires_at AS TEXT)) FROM policy_overrides WHERE name = 'momnet'")"
    assert_eq "041: revoked (expresss) and expired (chalkk) ALLOWs not copied" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE name IN ('expresss', 'chalkk') AND project_id <> ${P_ALPHA}")"

    assert_eq "025: no non-canonical PyPI override names left" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'pypi' AND name IN ('Reqeusts', 'PyYAML')")"
    local p
    for p in "$P_DEFAULT" "$P_ALPHA" "$P_BETA"; do
        assert_eq "025: project ${p} holds exactly one active ALLOW 'pyyaml'" "1" \
            "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${p} AND ecosystem = 'pypi' AND name = 'pyyaml' AND revoked = FALSE")"
        assert_eq "025: project ${p} holds one active ALLOW 'reqeusts'" "1" \
            "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${p} AND ecosystem = 'pypi' AND name = 'reqeusts' AND revoked = FALSE")"
        assert_eq "025/049: project ${p} holds one active NuGet ALLOW corp.lib 1.0.0-rc1" "1" \
            "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${p} AND ecosystem = 'nuget' AND name = 'corp.lib' AND version = '1.0.0-rc1' AND revoked = FALSE")"
    done
    assert_eq "025: no mixed-case NuGet override left" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'nuget' AND (name <> LOWER(name) OR version <> LOWER(version))")"
    assert_eq "025: duplicates revoked with the migration suffix (pyyaml + corp.lib, 3 projects)" "6" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE revoked = TRUE AND reason LIKE '%(revoked by migration 025: duplicate of override #%'")"
    assert_eq "025: one OVERRIDE_REVOKED audit row per revoked duplicate" "6" \
        "$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'OVERRIDE_REVOKED' AND user_email = 'migration:025'")"

    assert_eq "048: legacy-segment ALLOW renamed to the scoped name in every project" "3" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'npm' AND name = '@isaacs/string-locale-compare' AND kind = 'allow' AND revoked = FALSE")"
    assert_eq "048: no active override on the legacy segment" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE name = 'isaacs_string-locale-compare' AND revoked = FALSE")"
    assert_eq "048: OVERRIDE_RENAMED audit rows" "3" \
        "$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'OVERRIDE_RENAMED' AND user_email = 'migration:048'")"

    assert_eq "050: alpha DENY on the colliding legacy name now on both repositories" "2" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${P_ALPHA} AND ecosystem = 'docker' AND kind = 'deny' AND revoked = FALSE AND name IN ('_push_upg_ua_sapp', '_push_upg_sa_uapp')")"
    assert_eq "050: solo ALLOW (and its 041 copies) renamed" "3" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker' AND kind = 'allow' AND revoked = FALSE AND name = '_push_upg_ssolo'")"
    assert_eq "050: no active override on a legacy docker name" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker' AND name LIKE '\_internal\_%' ESCAPE '\\' AND revoked = FALSE")"
}

check_artifact_rows() {
    section "artifacts / quarantines: rows (044, 047, 048, 049, 050)"
    assert_like "044: typosquat placeholder marked soft" "soft quarantine: typosquat*" \
        "$(q "SELECT quarantine_reason FROM artifact_status WHERE artifact_id = 'npm:axois:*'")"
    assert_eq "044: legacy scanner verdict marked soft" "soft quarantine: ${SOFT_SCANNER_REASON}" \
        "$(q "SELECT quarantine_reason FROM artifact_status WHERE artifact_id = '${ID_PYPI_SIX}'")"
    assert_eq "044: manual quarantine with a stale license reason stays hard" "QUARANTINED|${STALE_REASON}" \
        "$(q "SELECT status || '|' || quarantine_reason FROM artifact_status WHERE artifact_id = '${ID_MAVEN_GAV}'")"

    assert_eq "047: per-file Maven row carries the GAV quarantine (hard)" "QUARANTINED|${STALE_REASON}" \
        "$(q "SELECT status || '|' || quarantine_reason FROM artifact_status WHERE artifact_id = '${ID_MAVEN_FILE}'")"
    assert_eq "047: legacy GAV row kept as history" "1" "$(q "SELECT COUNT(*) FROM artifacts WHERE id = '${ID_MAVEN_GAV}'")"
    assert_eq "047: QUARANTINED audit row for the per-file copy" "1" \
        "$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'QUARANTINED' AND artifact_id = '${ID_MAVEN_FILE}' AND user_email = 'migration:047'")"
    assert_eq "047: sha256 pin copied to the per-file row" \
        "$(q "SELECT sha256 FROM artifacts WHERE id = '${ID_MAVEN_GAV}'")" \
        "$(q "SELECT sha256 FROM artifacts WHERE id = '${ID_MAVEN_FILE}'")"

    assert_eq "048: clean scoped npm artifact moved to the new ID" "1|0" \
        "$(q "SELECT (SELECT COUNT(*) FROM artifacts WHERE id = '${ID_NPM_ISAACS_NEW}' AND name = '@isaacs/string-locale-compare') || '|' || (SELECT COUNT(*) FROM artifacts WHERE id = '${ID_NPM_ISAACS_OLD}')")"
    assert_eq "048: quarantined scoped npm artifact: new ID quarantined" "QUARANTINED" \
        "$(q "SELECT status FROM artifact_status WHERE artifact_id = '${ID_NPM_TOOT_NEW}'")"
    assert_eq "048: quarantined scoped npm artifact: legacy ID kept as a blocked stub" "QUARANTINED|tootallnate_once|" \
        "$(q "SELECT s.status || '|' || a.name || '|' || a.sha256 FROM artifacts a JOIN artifact_status s ON s.artifact_id = a.id WHERE a.id = '${ID_NPM_TOOT_OLD}'")"

    assert_eq "049: legacy mixed-case NuGet row merged away" "0" "$(q "SELECT COUNT(*) FROM artifacts WHERE id = '${ID_NUGET_LEGACY}'")"
    assert_eq "049: canonical NuGet row inherits the (most restrictive) quarantine" "QUARANTINED" \
        "$(q "SELECT status FROM artifact_status WHERE artifact_id = '${ID_NUGET_CANON}'")"
    assert_eq "049: ARTIFACT_DELETED audit row for the legacy ID" "1" \
        "$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'ARTIFACT_DELETED' AND artifact_id = '${ID_NUGET_LEGACY}' AND user_email = 'migration:049'")"
    assert_eq "049: audit history of the legacy ID untouched" "1" \
        "$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'QUARANTINED' AND artifact_id = '${ID_NUGET_LEGACY}' AND user_email = 'upgrade-e2e'")"

    assert_eq "050: solo hard quarantine moved to the injective ID" "QUARANTINED|" \
        "$(q "SELECT status || '|' || COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id = 'docker:_push_upg_ssolo:1.0'")"
    assert_eq "050: solo legacy row deleted" "0" "$(q "SELECT COUNT(*) FROM artifacts WHERE id = 'docker:_internal_upg_solo:1.0'")"
    assert_eq "050: solo tag points at the new ID" "docker:_push_upg_ssolo:1.0" \
        "$(q "SELECT t.artifact_id FROM docker_tags t JOIN docker_repositories r ON r.id = t.repo_id WHERE r.name = 'upg/solo' AND t.tag = '1.0'")"
    assert_eq "050: tag-owned colliding manifest goes to its owner only" "1|0" \
        "$(q "SELECT (SELECT COUNT(*) FROM artifacts WHERE id = 'docker:_push_upg_ua_sapp:1.0') || '|' || (SELECT COUNT(*) FROM artifacts WHERE id = 'docker:_push_upg_sa_uapp:1.0')")"
    assert_eq "050: ambiguous soft quarantine copied to both colliding repositories" "2" \
        "$(q "SELECT COUNT(*) FROM artifact_status WHERE artifact_id IN ('docker:_push_upg_ua_sapp:2.0', 'docker:_push_upg_sa_uapp:2.0') AND status = 'QUARANTINED' AND quarantine_reason LIKE 'soft quarantine: %'")"
    local n
    n=$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'ARTIFACT_ID_MIGRATED' AND user_email = 'migration:050'")
    if [ "${n:-0}" -ge 3 ] 2>/dev/null; then pass "050: ARTIFACT_ID_MIGRATED audit rows written (${n})"; else fail "050: ARTIFACT_ID_MIGRATED audit rows: ${n}"; fi
    assert_eq "045 (SQL): docker_blob_uploads backfilled from docker_blob_refs" "1" \
        "$(q "SELECT COUNT(*) FROM docker_blob_uploads WHERE blob_digest = 'sha256:upgsololayer'")"
    assert_eq "042 (SQL): historical CRITICAL run marked handled" "1" \
        "$(q "SELECT COUNT(*) FROM scan_run_notifications WHERE scan_run_id = ${SCAN_RUN_ID:-0}")"
}

check_extra_index_rescan() {
    section "extra-index artifacts without scanner results queued for rescan (SQL 046)"
    local pending="PENDING_SCAN|scan pending: required scanner unavailable|1"
    local cols="status || '|' || COALESCE(quarantine_reason, '') || '|' || CASE WHEN rescan_due_at IS NULL THEN 0 ELSE 1 END"
    assert_eq "SQL 046: CLEAN extra-index artifact without scan results is pending and blocked" "$pending" \
        "$(q "SELECT ${cols} FROM artifact_status WHERE artifact_id = '${ID_XI_BARE}'")"
    assert_eq "SQL 046: SUSPICIOUS extra-index artifact with only extra-licenses is pending and blocked" "$pending" \
        "$(q "SELECT ${cols} FROM artifact_status WHERE artifact_id = '${ID_XI_LICENSES}'")"
    assert_eq "SQL 046: extra-index artifact with a scanner result stays CLEAN" "CLEAN" \
        "$(q "SELECT status FROM artifact_status WHERE artifact_id = '${ID_XI_SCANNED}'")"
    assert_eq "SQL 046: hard-quarantined extra-index artifact untouched" "QUARANTINED|" \
        "$(q "SELECT status || '|' || COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id = '${ID_XI_HARD}'")"
    assert_eq "SQL 046: soft-quarantined extra-index artifact without scan results is pending and blocked" "$pending" \
        "$(q "SELECT ${cols} FROM artifact_status WHERE artifact_id = '${ID_XI_SOFT}'")"
    assert_eq "SQL 046: soft-quarantined extra-index artifact with a scanner result stays soft" "QUARANTINED|soft quarantine: suspicious verdict from scanner" \
        "$(q "SELECT status || '|' || COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id = '${ID_XI_SOFT_SCANNED}'")"
    assert_eq "SQL 046: base-keyed npm tag history of an extra-index package deleted, public-only kept" "0|1" \
        "$(q "SELECT (SELECT COUNT(*) FROM tag_digest_history WHERE ecosystem = 'npm' AND name = 'upg-corp-bare') || '|' || (SELECT COUNT(*) FROM tag_digest_history WHERE ecosystem = 'npm' AND name = 'upg-public-bare')")"
    assert_eq "SQL 046: base-ecosystem artifact without scan results untouched" "CLEAN" \
        "$(q "SELECT status FROM artifact_status WHERE artifact_id = '${ID_BASE_BARE}'")"
    assert_eq "SQL 047: artifact_status.rescan_attempts added, 0 on every migrated row" "0" \
        "$(q "SELECT COUNT(*) FROM artifact_status WHERE rescan_attempts <> 0")"
    assert_eq "SQL 047: rescan_attempts column present" "1" \
        "$(q "SELECT COUNT(*) FROM artifact_status WHERE artifact_id = '${ID_XI_BARE}' AND rescan_attempts = 0")"
    assert_eq "SQL 046: one RESCAN_QUEUED audit row per queued artifact, none for the rest" "1|0|1|1|0|0|0" \
        "$(q "SELECT (SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED' AND artifact_id = '${ID_XI_SOFT}') || '|' || (SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED' AND artifact_id = '${ID_XI_SOFT_SCANNED}') || '|' || (SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED' AND artifact_id = '${ID_XI_BARE}') || '|' || (SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED' AND artifact_id = '${ID_XI_LICENSES}') || '|' || (SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED' AND artifact_id = '${ID_XI_SCANNED}') || '|' || (SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED' AND artifact_id = '${ID_XI_HARD}') || '|' || (SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED' AND artifact_id = '${ID_BASE_BARE}')")"
}

check_docker_upstream_rows() {
    section "Docker pull-through IDs: rows (051)"
    assert_eq "051: clean tag moved to the injective ID, sha256 blanked (tag ref)" "1|CLEAN|" \
        "$(q "SELECT COUNT(*) || '|' || MAX(s.status) || '|' || MAX(a.sha256) FROM artifacts a JOIN artifact_status s ON s.artifact_id = a.id WHERE a.id = '${ID_DOCKER_HELLO_NEW}'")"
    assert_eq "051: legacy clean tag row removed" "0" "$(q "SELECT COUNT(*) FROM artifacts WHERE id = '${ID_DOCKER_HELLO_OLD}'")"
    assert_like "051: manual (hard) quarantine carried to the new ID" "QUARANTINED|*" \
        "$(q "SELECT status || '|' || COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id = '${ID_DOCKER_BUSYBOX_NEW}'")"
    assert_eq "051: carried quarantine is not marked soft" "0" \
        "$(q "SELECT COUNT(*) FROM artifact_status WHERE artifact_id = '${ID_DOCKER_BUSYBOX_NEW}' AND quarantine_reason LIKE 'soft quarantine: %'")"
    assert_eq "051: colliding soft quarantine copied to both candidate repositories" "2" \
        "$(q "SELECT COUNT(*) FROM artifact_status WHERE artifact_id IN ('docker:${DOCKER_COLL_A}:latest', 'docker:${DOCKER_COLL_B}:latest') AND status = 'QUARANTINED' AND quarantine_reason LIKE 'soft quarantine: %'")"
    assert_eq "051: DENY on the shared legacy name copied to both repositories (alpha)" "2" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${P_ALPHA} AND ecosystem = 'docker' AND kind = 'deny' AND revoked = FALSE AND name IN ('${DOCKER_COLL_A}', '${DOCKER_COLL_B}')")"
    assert_eq "051: ambiguous ALLOW (alpha's + its 041 copies) revoked" "3" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker' AND kind = 'allow' AND name = '${DOCKER_COLL_LEGACY}' AND revoked = TRUE")"
    assert_eq "051: no ALLOW on either colliding repository" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker' AND kind = 'allow' AND revoked = FALSE AND name IN ('${DOCKER_COLL_A}', '${DOCKER_COLL_B}')")"
    assert_eq "051: OVERRIDE_REVOKED audit rows for the ambiguous ALLOWs" "3" \
        "$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'OVERRIDE_REVOKED' AND user_email = 'migration:051'")"
    assert_eq "051: single-repository ALLOW (and its 041 copies) renamed" "3" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker' AND kind = 'allow' AND revoked = FALSE AND name = '_pull_docker.io_slibrary_shello-world'")"
    assert_eq "051: no active override on a legacy pull-through name" "0" \
        "$(q "SELECT COUNT(*) FROM policy_overrides WHERE ecosystem = 'docker' AND revoked = FALSE AND name LIKE 'docker\_io\_%' ESCAPE '\\'")"
    local n
    n=$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'ARTIFACT_ID_MIGRATED' AND user_email = 'migration:051'")
    if [ "${n:-0}" -ge 4 ] 2>/dev/null; then pass "051: ARTIFACT_ID_MIGRATED audit rows written (${n})"; else fail "051: ARTIFACT_ID_MIGRATED audit rows: ${n}"; fi
    n=$(q "SELECT COUNT(*) FROM audit_log WHERE event_type IN ('OVERRIDE_RENAMED', 'OVERRIDE_CREATED') AND user_email = 'migration:051'")
    if [ "${n:-0}" -ge 4 ] 2>/dev/null; then pass "051: override rename/copy audit rows written (${n})"; else fail "051: OVERRIDE_RENAMED/CREATED audit rows: ${n}"; fi
}

check_cve_ignores() {
    section "CVE ignore expiry (046)"
    local got
    got=$(api GET "/vulnerabilities/components/${COMPONENT_ID}/ignores?include=expired")
    assert_eq "046: long ignore keeps its instant (API, UTC)" "$IGN_LONG_UTC" \
        "$(jq -r '.items[]? | select(.cve_id == "CVE-2099-0002") | .expires_at' <<<"$got" | sed 's/\.0*Z$/Z/')"
    if [ "$BACKEND" = sqlite ]; then
        assert_like "046: SQLite expiry rewritten to UTC" "*+00:00" \
            "$(q "SELECT CAST(expires_at AS TEXT) FROM cve_ignores WHERE cve_id = 'CVE-2099-0002'")"
        assert_eq "046: no offset other than +00:00 left" "0" \
            "$(q "SELECT COUNT(*) FROM cve_ignores WHERE expires_at IS NOT NULL AND CAST(expires_at AS TEXT) NOT LIKE '%+00:00'")"
    fi
    # The short ignore expired (in real time) before this point; with the old
    # +14:00 text, SQLite compared it lexically as still active.
    local wait=$(( IGN_SHORT_EPOCH + 2 - $(date -u +%s) ))
    [ "$wait" -gt 0 ] && sleep "$wait"
    assert_eq "046: expired ignore no longer listed as active" "" \
        "$(jq -r '.items[]? | select(.cve_id == "CVE-2099-0001") | .cve_id' <<<"$(api GET "/vulnerabilities/components/${COMPONENT_ID}/ignores")")"
}

check_behaviour() {
    section "behaviour through the proxy after the upgrade"
    P_GAMMA=$(create_project gamma)
    if [ -n "$P_GAMMA" ]; then pass "new gate: project gamma created after the upgrade (${P_GAMMA})"; else fail "new gate: create project gamma"; fi

    # 041: exceptions existing projects had survive as their own rows; projects
    # created after the upgrade get nothing from the old global rows.
    expect_pass  "041: alpha still gets npm axois (copied global ALLOW)" alpha "$U_NPM_TYPO_AXOIS"
    expect_pass  "041: default still gets npm axois" default "$U_NPM_TYPO_AXOIS"
    expect_block "041: beta still blocked on axois (own DENY beats the copy)" beta "$U_NPM_TYPO_AXOIS"
    expect_block "041: new project gamma blocked on axois (global rows are gone)" gamma "$U_NPM_TYPO_AXOIS"
    expect_pass  "041: alpha gets momnet (own ALLOW, not expired)" alpha "$U_NPM_TYPO_MOMNET"
    expect_pass  "041: beta gets momnet (copied ALLOW)" beta "$U_NPM_TYPO_MOMNET"
    expect_block "041: gamma blocked on momnet" gamma "$U_NPM_TYPO_MOMNET"
    expect_block "revoked ALLOW stays revoked (alpha expresss)" alpha "$U_NPM_TYPO_EXPRESSS"
    expect_block "expired ALLOW stays expired (alpha chalkk)" alpha "$U_NPM_TYPO_CHALKK"
    expect_block "DENY survives: beta blocked on is-number" beta "$U_NPM_ISNUMBER"
    expect_pass  "DENY is beta's only: alpha gets is-number" alpha "$U_NPM_ISNUMBER"
    expect_pass  "DENY is beta's only: gamma gets is-number" gamma "$U_NPM_ISNUMBER"
    # 025: the non-canonical 'Reqeusts' override never matched before; now it does.
    expect_pass  "025: alpha now gets pypi reqeusts (override canonicalised)" alpha "$U_PYPI_TYPO_REQEUSTS"
    expect_pass  "025+041: beta gets pypi reqeusts (copy)" beta "$U_PYPI_TYPO_REQEUSTS"
    expect_block "025: gamma blocked on pypi reqeusts" gamma "$U_PYPI_TYPO_REQEUSTS"
    # 048: the clean scoped package is served under its new ID.
    expect_pass  "048: scoped npm @isaacs/string-locale-compare served" alpha "$U_NPM_ISAACS"

    # Hard quarantines block every project, override or not.
    local p
    for p in alpha beta gamma; do
        expect_block "047: hard-quarantined maven jar refused for ${p}" "$p" "$U_MAVEN_HAMCREST"
        expect_block "048: hard-quarantined scoped npm tarball refused for ${p}" "$p" "$U_NPM_TOOTALLNATE"
        expect_block "049: hard-quarantined NuGet package refused for ${p}" "$p" "$U_NUGET_PLATFORMS"
    done
    for p in alpha beta gamma; do
        expect_block "051: hard-quarantined docker busybox:1.36.1 refused for ${p}" "$p" "$U_DOCKER_BUSYBOX" -H "$DOCKER_ACCEPT"
    done
    expect_pass "051: clean docker hello-world:latest served under the new ID (alpha)" alpha "$U_DOCKER_HELLO" -H "$DOCKER_ACCEPT"
    expect_pass "051: clean docker hello-world:latest served under the new ID (gamma)" gamma "$U_DOCKER_HELLO" -H "$DOCKER_ACCEPT"
    assert_eq "051: re-fetched hello-world row has its sha256 again" "1" \
        "$(q "SELECT COUNT(*) FROM artifacts WHERE id = '${ID_DOCKER_HELLO_NEW}' AND sha256 <> ''")"
    assert_eq "new gate: override on a legacy Docker name refused" "400" \
        "$(project_override "$P_GAMMA" docker "$DOCKER_COLL_LEGACY" allow package '' 'legacy name after upgrade')"
    local rel_body rel_path
    rel_body=$(jq -nc --argjson p "${P_GAMMA:-0}" '{project_id:$p}')
    rel_path="/artifacts/$(urlenc "docker:${DOCKER_COLL_LEGACY}:latest")/release"
    assert_eq "new gate: release of a legacy Docker row refused" "409" "$(api_code POST "$rel_path" "$rel_body")"
    assert_like "new gate: ... with error legacy_docker_artifact" "*legacy_docker_artifact*" "$(cat "${WORK}/last.json" 2>/dev/null)"
    expect_block "047: GAV hard quarantine also blocks another file (-sources.jar)" alpha "$U_MAVEN_HAMCREST_SRC"
    # #418: a NULL reason is a hard quarantine -> 403 with a BLOCKED audit
    # row; a 503 (status read error) is a failure.
    local isarray_blocked
    isarray_blocked=$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'BLOCKED' AND artifact_id = '${ID_NPM_ISARRAY}'")
    for p in alpha gamma; do
        expect_block "legacy hard quarantine with a NULL reason refused for ${p} (npm isarray)" "$p" "$U_NPM_ISARRAY"
    done
    assert_eq "legacy NULL-reason refusals wrote a BLOCKED audit row each" "$(( ${isarray_blocked:-0} + 2 ))" \
        "$(q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'BLOCKED' AND artifact_id = '${ID_NPM_ISARRAY}'")"
    assert_eq "new gate: gamma ALLOW on the hard-quarantined maven GAV accepted" "201" \
        "$(project_override "$P_GAMMA" maven org.hamcrest:hamcrest-core allow version 1.3 'gamma allow hard')"
    expect_block "hard stays hard: gamma's ALLOW does not lift the maven quarantine" gamma "$U_MAVEN_HAMCREST"

    # Soft quarantine (044-marked): blocked until a project ALLOW, then only
    # for that project; artifact_status (shared) is not touched.
    expect_block "044: soft-quarantined pypi six refused for alpha" alpha "$U_PYPI_SIX"
    expect_block "044: soft-quarantined pypi six refused for gamma" gamma "$U_PYPI_SIX"
    assert_eq "new gate: gamma ALLOW on soft-quarantined six" "201" \
        "$(project_override "$P_GAMMA" pypi six allow version 1.16.0 'gamma allow soft')"
    expect_pass  "soft + own ALLOW: gamma gets six" gamma "$U_PYPI_SIX"
    expect_block "soft + another project's ALLOW: alpha still refused six" alpha "$U_PYPI_SIX"
    assert_like "shared status of six unchanged by gamma's ALLOW" "QUARANTINED|soft quarantine: *" \
        "$(q "SELECT status || '|' || quarantine_reason FROM artifact_status WHERE artifact_id = '${ID_PYPI_SIX}'")"

    # Overrides written after the upgrade are per project.
    # (expresss: its old ALLOW was revoked, so the active-override slot is free.)
    assert_eq "new gate: alpha ALLOW npm expresss (fresh)" "201" "$(project_override "$P_ALPHA" npm expresss allow package '' 'alpha allow expresss after upgrade')"
    expect_pass  "new ALLOW applies to alpha" alpha "$U_NPM_TYPO_EXPRESSS"
    expect_block "new ALLOW does not apply to beta" beta "$U_NPM_TYPO_EXPRESSS"
    expect_block "new ALLOW does not apply to gamma" gamma "$U_NPM_TYPO_EXPRESSS"
}

# fingerprint — stable digest of the rows the migrations write.
fingerprint() {
    {
        echo "schema:$(q "SELECT COUNT(*) || ':' || MAX(version) FROM schema_migrations")"
        echo "data:"; q "SELECT name || '@' || CAST(applied_at AS TEXT) FROM data_migrations ORDER BY name"
        echo "overrides:"; q "SELECT id || '|' || ecosystem || '|' || name || '|' || version || '|' || COALESCE(project_id, 0) || '|' || kind || '|' || CASE WHEN revoked THEN 1 ELSE 0 END || '|' || reason FROM policy_overrides ORDER BY id"
        echo "artifacts:"; q "SELECT id || '|' || name || '|' || version || '|' || sha256 FROM artifacts ORDER BY id"
        echo "status:"; q "SELECT artifact_id || '|' || status || '|' || COALESCE(quarantine_reason, '') FROM artifact_status ORDER BY artifact_id"
        echo "rescan-queued:"; q "SELECT COUNT(*) FROM audit_log WHERE event_type = 'RESCAN_QUEUED'"
        echo "migration-audit:"; q "SELECT event_type || '|' || artifact_id || '|' || user_email || '|' || COALESCE(reason, '') FROM audit_log WHERE user_email LIKE 'migration:%' ORDER BY id"
        echo "docker_tags:"; q "SELECT repo_id || '|' || tag || '|' || COALESCE(artifact_id, '') FROM docker_tags ORDER BY repo_id, tag"
        echo "cve_ignores:"; q "SELECT id || '|' || CAST(expires_at AS TEXT) FROM cve_ignores ORDER BY id"
    } >"$1"
}

check_idempotent_restart() {
    section "idempotency: restart the new gate on the migrated database"
    fingerprint "${WORK}/fp1"
    if grep -q SQLERR "${WORK}/fp1" || [ "$(wc -l <"${WORK}/fp1")" -lt 50 ]; then
        fail "fingerprint query broken: $(grep -m3 SQLERR "${WORK}/fp1")"
    fi
    "${COMPOSE[@]}" stop gate-new >/dev/null 2>&1
    "${COMPOSE[@]}" rm -f gate-new >/dev/null 2>&1
    if ! wait_healthy gate-new; then
        fail "new gate restart: not healthy"
        return
    fi
    pass "new gate restarted healthy"
    sleep 2
    fingerprint "${WORK}/fp2"
    if diff -u "${WORK}/fp1" "${WORK}/fp2" >"${WORK}/fp.diff"; then
        pass "restart changes no migrated row (schema/data migrations, overrides, artifacts, status, migration audit, tags, ignores)"
    else
        fail "restart changed migrated rows: $(head -40 "${WORK}/fp.diff")"
    fi
    local applied
    applied=$("${COMPOSE[@]}" logs --no-color gate-new 2>&1 | grep -c 'applying data migration' || true)
    assert_eq "restart applies no data migration" "0" "$applied"
}

# ---------------------------------------------------------------------------
# One full scenario per backend
# ---------------------------------------------------------------------------
run_backend() {
    BACKEND="$1"
    export UPG_DB_BACKEND="$BACKEND"
    local t0; t0=$(date +%s)
    section "start (old: ${UPG_OLD_IMAGE}, new: ${UPG_NEW_IMAGE})"
    "${COMPOSE[@]}" --profile tools down -v --remove-orphans >/dev/null 2>&1 || true

    if [ "$BACKEND" = postgres ] && ! start_postgres; then
        fail "postgres did not become healthy"
        return
    fi
    if ! wait_healthy gate-old; then
        fail "old gate v${UPG_OLD_VERSION} did not become healthy"
        return
    fi
    pass "old gate v${UPG_OLD_VERSION} healthy on an empty ${BACKEND} database"
    assert_eq "old gate: schema at 040, no newer migrations" "40" "$(q "SELECT MAX(version) FROM schema_migrations")"

    seed_with_old_gate || { fail "seed with the old gate aborted"; return; }

    "${COMPOSE[@]}" stop gate-old >/dev/null 2>&1
    "${COMPOSE[@]}" rm -f gate-old >/dev/null 2>&1
    seed_legacy_sql || return

    section "upgrade: start ${UPG_NEW_IMAGE} on the same database"
    if ! wait_healthy gate-new; then
        fail "new gate did not become healthy on the upgraded database"
        return
    fi
    pass "new gate healthy after the upgrade"
    "${COMPOSE[@]}" logs --no-color gate-new >"${WORK}/gate-new-first.log" 2>&1
    local n
    n=$(grep -c 'data migration applied' "${WORK}/gate-new-first.log" || true)
    assert_eq "new gate applied the 8 pending data migrations" "8" "$n"

    check_migrations_recorded
    check_override_rows
    check_artifact_rows
    check_extra_index_rescan
    check_docker_upstream_rows
    check_cve_ignores
    check_behaviour
    check_idempotent_restart

    "${COMPOSE[@]}" --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
    log "[${BACKEND}] done in $(( $(date +%s) - t0 )) s"
}

main() {
    local t0; t0=$(date +%s)
    for tool in docker curl jq; do
        command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 2; }
    done
    BACKEND="setup"
    log "pulling ${UPG_OLD_IMAGE}"
    docker pull --platform linux/amd64 -q "$UPG_OLD_IMAGE" >/dev/null || { echo "cannot pull ${UPG_OLD_IMAGE}" >&2; exit 1; }
    if [ "$SKIP_BUILD" = 0 ]; then
        log "building ${UPG_NEW_IMAGE} from docker/Dockerfile"
        if ! docker build -q -f "${REPO_ROOT}/docker/Dockerfile" -t "$UPG_NEW_IMAGE" "$REPO_ROOT" >/dev/null; then
            echo "build of ${UPG_NEW_IMAGE} failed" >&2
            exit 1
        fi
    fi
    local b
    for b in $BACKENDS; do
        run_backend "$b"
    done

    printf '\n=== Summary: %d passed, %d failed (%d s) ===\n' "$PASS" "$FAIL" "$(( $(date +%s) - t0 ))"
    if [ "$FAIL" -gt 0 ]; then
        printf 'Failed checks:\n'
        printf '  %s\n' "${FAILED[@]}"
        exit 1
    fi
}

# Sourcing the file (for debugging single phases) does not run anything.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main
fi
