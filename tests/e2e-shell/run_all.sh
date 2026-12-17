#!/usr/bin/env bash
# run_all.sh — Containerized E2E test orchestrator for Shieldoo Gate
#
# Runs ALL E2E test suites sequentially inside the test-runner container.
# Exits with non-zero on any test failure.
#
# This script is the ENTRYPOINT for docker-compose test-runner service.
# It can also be run directly on the host if all tools are installed.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Source helpers (sets up URLs, logging, assertions)
source "${SCRIPT_DIR}/helpers.sh"

# Source all test files (defines test_* functions)
source "${SCRIPT_DIR}/test_pypi.sh"
source "${SCRIPT_DIR}/test_pypi_multi_index.sh"
source "${SCRIPT_DIR}/test_npm.sh"
source "${SCRIPT_DIR}/test_npm_multi_index.sh"
source "${SCRIPT_DIR}/test_nuget.sh"
source "${SCRIPT_DIR}/test_nuget_multi_index.sh"
source "${SCRIPT_DIR}/test_docker.sh"
source "${SCRIPT_DIR}/test_docker_registry.sh"
source "${SCRIPT_DIR}/test_docker_push_durable.sh"
source "${SCRIPT_DIR}/test_maven.sh"
source "${SCRIPT_DIR}/test_maven_multi_index.sh"
source "${SCRIPT_DIR}/test_rubygems.sh"
source "${SCRIPT_DIR}/test_rubygems_multi_index.sh"
source "${SCRIPT_DIR}/test_gomod.sh"
source "${SCRIPT_DIR}/test_gomod_multi_index.sh"
source "${SCRIPT_DIR}/test_api.sh"
source "${SCRIPT_DIR}/test_proxy_auth.sh"
source "${SCRIPT_DIR}/test_admin_auth.sh"
source "${SCRIPT_DIR}/test_policy_tiers.sh"
source "${SCRIPT_DIR}/test_typosquat.sh"
source "${SCRIPT_DIR}/test_version_diff.sh"
source "${SCRIPT_DIR}/test_oversized_artifact.sh"
source "${SCRIPT_DIR}/test_reputation.sh"
source "${SCRIPT_DIR}/test_integrity.sh"
source "${SCRIPT_DIR}/test_projects.sh"
source "${SCRIPT_DIR}/test_per_project_overrides.sh"
source "${SCRIPT_DIR}/test_project_isolation.sh"
source "${SCRIPT_DIR}/test_followup_fixes.sh"
source "${SCRIPT_DIR}/test_disabled_projects.sh"
source "${SCRIPT_DIR}/test_sbom.sh"
source "${SCRIPT_DIR}/test_license_policy.sh"
source "${SCRIPT_DIR}/test_license_per_project.sh"
source "${SCRIPT_DIR}/test_vuln_scan_negative.sh"
source "${SCRIPT_DIR}/test_vuln_scan_lifecycle.sh"
source "${SCRIPT_DIR}/test_vuln_scan_pypi.sh"
source "${SCRIPT_DIR}/test_vuln_scan_npm.sh"
source "${SCRIPT_DIR}/test_vuln_scan_docker.sh"
source "${SCRIPT_DIR}/test_vuln_scan_log_redaction.sh"
source "${SCRIPT_DIR}/test_vuln_scan_super_token_audit.sh"
source "${SCRIPT_DIR}/test_vuln_scan_ai_ssrf.sh"
source "${SCRIPT_DIR}/test_vuln_scan_shdg.sh"
source "${SCRIPT_DIR}/test_vuln_notifications.sh"
source "${SCRIPT_DIR}/test_override_migration.sh"

# E2E_ONLY selects suites: a space- or comma-separated list of test function
# names or bash glob patterns, e.g.
#   E2E_ONLY="test_project_isolation_* test_override_migration"
# Empty (default) runs every suite. A filter that selects no suite fails the
# run, so a typo cannot turn into a green run that tested nothing.
_E2E_RAN=0
e2e_run() {
    local fn="$1" pat
    local -a pats=()
    if [ -n "${E2E_ONLY:-}" ]; then
        # read -a splits without pathname expansion, so a pattern such as
        # test_vuln_scan_* is not expanded against the test_*.sh files.
        IFS=', ' read -r -a pats <<<"$E2E_ONLY"
        for pat in "${pats[@]}"; do
            # shellcheck disable=SC2053 # glob match is intended
            if [[ "$fn" == $pat ]]; then
                _E2E_RAN=$((_E2E_RAN + 1))
                "$fn"
                return
            fi
        done
        return
    fi
    "$fn"
}

_run_label=""
if [ "${SGW_PROXY_AUTH_ENABLED:-false}" = "true" ]; then
    _run_label=" [auth enabled]"
fi
echo "=== Shieldoo Gate E2E Test Suite (containerized)${_run_label} ==="
echo "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [ -n "${E2E_ONLY:-}" ]; then
    echo "Suite filter (E2E_ONLY): ${E2E_ONLY}"
fi
echo ""

# When running inside docker-compose, COMPOSE_FILE is not set (no docker CLI needed).
# The docker_logs helper requires COMPOSE_FILE; make it a no-op in container mode.
if [ -z "${COMPOSE_FILE:-}" ]; then
    # In container mode, read logs from the shared log file instead of docker compose.
    # Brief sleep allows volume-shared file content to become visible across containers.
    docker_logs() {
        local log_file="/var/log/shieldoo-gate/gate.log"
        if [ -f "$log_file" ]; then
            sleep 1
            cat "$log_file"
        else
            echo "(docker_logs not available inside container — skipping log inspection)"
        fi
    }
fi

# Wait for shieldoo-gate to be ready (in-container the URL comes from env vars)
log_section "Shieldoo Gate E2E Test Suite"
log_info "Waiting for shieldoo-gate readiness..."

MAX_WAIT=120
ELAPSED=0
HEALTH_URL="${E2E_ADMIN_URL}/api/v1/health"
while [ "$ELAPSED" -lt "$MAX_WAIT" ]; do
    if curl -sf "$HEALTH_URL" > /dev/null 2>&1; then
        log_info "shieldoo-gate is ready (${ELAPSED}s elapsed)"
        break
    fi
    sleep 2
    ELAPSED=$(( ELAPSED + 2 ))
done

if [ "$ELAPSED" -ge "$MAX_WAIT" ]; then
    log_fail "shieldoo-gate did not become ready within ${MAX_WAIT}s"
    exit 1
fi

# ---------------------------------------------------------------------------
# Backend verification (pass 2/3: ensure production-like backends are used)
# ---------------------------------------------------------------------------
if [ "${SGW_CACHE_BACKEND:-}" = "s3" ] || [ "${SGW_CACHE_BACKEND:-}" = "azure_blob" ]; then
    log_section "Backend Verification (${SGW_CACHE_BACKEND})"
    GATE_LOG="/var/log/shieldoo-gate/gate.log"
    if [ -f "$GATE_LOG" ]; then
        if [ "${SGW_CACHE_BACKEND}" = "s3" ]; then
            if grep -q "s3 cache store initialized" "$GATE_LOG"; then
                log_pass "S3 cache backend active (versitygw)"
            else
                log_fail "S3 cache backend NOT detected in logs — may have fallen back to local"
            fi
        elif [ "${SGW_CACHE_BACKEND}" = "azure_blob" ]; then
            if grep -q "azure blob cache store initialized" "$GATE_LOG"; then
                log_pass "Azure Blob cache backend active (Azurite)"
            else
                log_fail "Azure Blob cache backend NOT detected in logs — may have fallen back to local"
            fi
        fi
        if grep -q "postgres connection pool configured" "$GATE_LOG"; then
            log_pass "PostgreSQL backend active"
        else
            log_fail "PostgreSQL backend NOT detected in logs — may have fallen back to SQLite"
        fi
    else
        log_info "Gate log not available — skipping backend verification"
    fi
fi

# ---------------------------------------------------------------------------
# AI scanner registration. It is best_effort in config.e2e.yaml, so a bridge
# that fails to start would turn it off silently and the AI pass would test
# nothing. When the run asks for AI, it must be registered and healthy.
# ---------------------------------------------------------------------------
if [ "${SGW_SCANNERS_AI_ENABLED:-false}" = "true" ]; then
    log_section "AI Scanner Registration"
    _ai_health=$(api_get "/api/v1/health" 2>/dev/null | jq -r '.scanners["ai-scanner"] | if . == null then "missing" else (.healthy | tostring) end' 2>/dev/null || true)
    if [ "$_ai_health" = "true" ]; then
        log_pass "AI scanner is registered and healthy (SGW_SCANNERS_AI_ENABLED=true)"
    else
        log_fail "AI scanner expected registered and healthy, /api/v1/health says '${_ai_health:-unreachable}'"
    fi
fi

# ---------------------------------------------------------------------------
# Run all test suites
# ---------------------------------------------------------------------------
e2e_run test_pypi
e2e_run test_pypi_multi_index
e2e_run test_npm
e2e_run test_npm_multi_index
e2e_run test_nuget
e2e_run test_nuget_multi_index
e2e_run test_docker
e2e_run test_docker_registry
e2e_run test_docker_push_durable
e2e_run test_maven
e2e_run test_maven_multi_index
e2e_run test_rubygems
e2e_run test_rubygems_multi_index
e2e_run test_gomod
e2e_run test_gomod_multi_index
e2e_run test_api
e2e_run test_proxy_auth
e2e_run test_admin_auth
e2e_run test_policy_tiers
e2e_run test_typosquat
e2e_run test_version_diff
e2e_run test_oversized_artifact
e2e_run test_reputation
e2e_run test_integrity
e2e_run test_projects
e2e_run test_per_project_overrides

# Project isolation (ADR-023): one project's overrides, license policy and
# blocks never change what another project gets.
e2e_run test_project_isolation_matrix
e2e_run test_project_isolation_no_project
e2e_run test_project_isolation_seeded
e2e_run test_project_isolation_docker
e2e_run test_project_isolation_api

# Disabled projects (#403 G8): a disabled project's requests and overrides.
e2e_run test_disabled_projects

# Follow-ups of the per-project-overrides epic (#403): injective artifact IDs
# (Maven per-file, npm scoped, NuGet casing, Go paths, Docker _push_/_pull_),
# repo-scoped pushed blobs and the scan-pending 503. It pushes
# docker/getting-started, which shadows that Docker Hub name for the rest of the
# pass (no later suite pulls it; library/<x> is never pushable, #421); it
# revokes every override it creates, so test_override_migration (041) copies
# nothing.
e2e_run test_followup_maven_per_file
e2e_run test_followup_npm_scoped_ids
e2e_run test_followup_nuget_casing
e2e_run test_followup_gomod_case_paths
e2e_run test_followup_docker_push_scope
e2e_run test_followup_docker_push_ids
e2e_run test_followup_scan_pending_503
e2e_run test_followup_expired_override

e2e_run test_sbom

# License policy: API guards + per-ecosystem enforcement.
# All ecosystem tests skip themselves when SGW_PROJECTS_MODE != strict
# OR proxy auth is disabled (see tests/e2e-shell/test_license_policy.sh).
e2e_run test_license_policy
e2e_run test_license_pypi
e2e_run test_license_npm
e2e_run test_license_nuget
e2e_run test_license_maven
e2e_run test_license_rubygems
e2e_run test_license_cache_hit

# Per-project license-release flow: 400 without project, 201 on project, GET listing, revoke.
e2e_run test_license_per_project

# License scenario L: global block + ALLOW in A, B-only project license policy.
e2e_run test_project_isolation_license

# Vulnerability-scan endpoints (push-from-CI SBOM upload, ignores, rescan, cursor pagination).
# Each function self-skips when the feature is disabled (503 from /summary).
e2e_run test_vuln_scan_negative
e2e_run test_vuln_scan_lifecycle
e2e_run test_vuln_scan_pypi
e2e_run test_vuln_scan_npm
e2e_run test_vuln_scan_docker
e2e_run test_vuln_scan_log_redaction
e2e_run test_vuln_scan_super_token_audit
e2e_run test_vuln_scan_ai_ssrf
e2e_run test_vuln_scan_shdg
e2e_run test_vuln_scan_shdg_image

# Component mapping across projects. After the vuln_scan_* suites: its SBOM
# uploads share the global token's scan-upload burst (10, then 1/minute).
e2e_run test_project_isolation_components

# Per-project new-CRITICAL e-mail (#403 G6): osv-mock + mailpit + a 20s
# vuln rescan, configured in pass 3 only (self-skips elsewhere). After the
# other SBOM uploads: it shares the global token's scan-upload limit and
# waits out a 429.
e2e_run test_vuln_notifications

# Migrations 041/044 re-run on the live PostgreSQL DB. MUST stay last: 041
# copies every active ALLOW row (also other suites' rows) into every project.
e2e_run test_override_migration

if [ -n "${E2E_ONLY:-}" ] && [ "$_E2E_RAN" -eq 0 ]; then
    log_fail "E2E_ONLY='${E2E_ONLY}' matched no test suite"
fi

# ---------------------------------------------------------------------------
# Summary and exit code
# ---------------------------------------------------------------------------
print_summary
