#!/usr/bin/env bash
# test_vuln_scan_docker.sh — per-ecosystem upload smoke for docker SBOMs.
# Sourced by run_all.sh; defines test_vuln_scan_docker().

# _vs_docker_osv_reachable → "true" / "false". Uses the result of the pypi
# upload (test_vuln_scan_pypi sets E2E_OSV_REACHABLE: its fixture always has
# OSV findings). When that suite did not run (E2E_ONLY), probe api.osv.dev
# from the runner directly.
_vs_docker_osv_reachable() {
    if [ -n "${E2E_OSV_REACHABLE:-}" ]; then
        echo "$E2E_OSV_REACHABLE"
        return
    fi
    local n
    n=$(curl -s --max-time 15 -X POST https://api.osv.dev/v1/query \
        -d '{"package":{"name":"requests","ecosystem":"PyPI"},"version":"2.10.0"}' 2>/dev/null \
        | jq '.vulns | length' 2>/dev/null || echo 0)
    if [ "${n:-0}" -gt 0 ] 2>/dev/null; then echo true; else echo false; fi
}

test_vuln_scan_docker() {
    log_section "Vuln-scan: docker ecosystem upload"

    # Skip when feature is disabled.
    local pre_status
    pre_status=$(admin_curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_ADMIN_URL}/api/v1/vulnerabilities/summary")
    if [ "$pre_status" = "503" ]; then
        log_skip "Vuln-scan: feature disabled"
        return
    fi

    # Bootstrap auth via the global super-token (same pattern as
    # test_vuln_scan_lifecycle). Skip if proxy auth not configured.
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" != "true" ] || [ -z "${SGW_PROXY_TOKEN:-}" ]; then
        log_skip "Vuln-scan docker: requires SGW_PROXY_AUTH_ENABLED=true + SGW_PROXY_TOKEN"
        return
    fi
    local bearer=(-H "Authorization: Bearer ${SGW_PROXY_TOKEN}")

    local fixture="${SCRIPT_DIR}/fixtures/vuln-scan/sbom-docker-vulnerable.json"
    if [ ! -f "$fixture" ]; then
        log_fail "Vuln-scan docker: fixture missing: $fixture"
        return
    fi

    local component="e2e-docker-$$"
    local upload_url="${E2E_ADMIN_URL}/api/v1/projects/default/components/${component}/scans?ecosystem=docker"

    local upload_resp
    upload_resp=$(curl -sf -X POST "$upload_url" "${bearer[@]}" \
        -H "Content-Type: application/vnd.cyclonedx+json" \
        --data-binary "@${fixture}")
    if [ -z "$upload_resp" ]; then
        log_fail "Vuln-scan docker: upload failed (empty body)"
        return
    fi
    local scan_run_id
    scan_run_id=$(echo "$upload_resp" | jq -r '.scan_run_id // empty')
    if [ -z "$scan_run_id" ]; then
        log_fail "Vuln-scan docker: no scan_run_id in response"
        return
    fi
    log_pass "Vuln-scan docker: upload accepted (scan_run_id=${scan_run_id})"

    # Poll for terminal status (max 30s).
    local status="unknown"
    local i
    for i in {1..30}; do
        sleep 1
        status=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/vulnerabilities/scan-runs/${scan_run_id}" \
            "${bearer[@]}" | jq -r '.status // "unknown"')
        case "$status" in
            done|failed) break ;;
        esac
    done
    if [ "$status" != "done" ]; then
        log_fail "Vuln-scan docker: scan terminal status=${status}, want done"
        return
    fi
    log_pass "Vuln-scan docker: scan terminal=done"

    # Findings should be non-empty for alpine 3.10.0 + openssl 1.1.1c-r0.
    local findings
    findings=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/vulnerabilities/scan-runs/${scan_run_id}/findings" \
        "${bearer[@]}" | jq '.items | length')
    if [ "${findings:-0}" -gt 0 ]; then
        log_pass "Vuln-scan docker: ${findings} findings reported (>0 expected)"
    elif [ "$(_vs_docker_osv_reachable)" = "false" ]; then
        # OSV itself is unreachable: nothing to assert about OS packages.
        log_skip "Vuln-scan docker: 0 findings and OSV is unreachable from the gate (pypi probe found nothing)"
    else
        # OSV answers (the pypi probe found findings), so 0 findings for
        # alpine 3.10 openssl 1.1.1c-r0 means OS packages are not matched.
        log_fail "Vuln-scan docker: 0 findings for alpine-3.10 apk packages although OSV is reachable"
    fi
}
