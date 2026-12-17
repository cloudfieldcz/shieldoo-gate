#!/usr/bin/env bash
# test_disabled_projects.sh — disabled projects (#403 G8).
#
#   test_disabled_projects   proxy auth passes (2, 3): disabling project A
#                            (DELETE /projects/{id}) and re-enabling it
#                            (PATCH enabled=true) never lets A's overrides
#                            reach project B; a disabled A's own requests are
#                            refused with 403 `project_disabled` (#417), for
#                            a typosquat AND a clean package, so a block by
#                            policy cannot pass for the refusal; override
#                            create on disabled A answers 409; A's ALLOW
#                            survives a disable/enable cycle; the API reports
#                            `enabled`.
#
# Lever: the typosquat pre-scan (npm), which consults the request project's
# overrides before any upstream call; fresh project labels per run.
#
# Sourced by run_all.sh; do NOT set -e here.

# _dis_set_enabled pid true|false → HTTP status of PATCH /projects/{id}
_dis_set_enabled() {
    admin_curl -s -o /dev/null -w "%{http_code}" -X PATCH "${E2E_ADMIN_URL}/api/v1/projects/$1" \
        -H "Content-Type: application/json" -d "{\"enabled\":$2}" || true
}

# _dis_refusal label url → "project_disabled" when the gate refuses the
# request as a disabled project (403 + error=project_disabled), otherwise
# "<http code>:<error field>" so a gate_block or a 200 never counts.
_dis_refusal() {
    local body code err
    body=$(mktemp)
    code=$(curl -s -o "$body" -w "%{http_code}" --max-time 120 -u "$1:${SGW_PROXY_TOKEN}" "$2") || true
    err=$(jq -r '.error // empty' <"$body" 2>/dev/null || true)
    rm -f "$body"
    if [ "$code" = "403" ] && [ "$err" = "project_disabled" ]; then
        echo "project_disabled"
    else
        echo "${code}:${err}"
    fi
}

# _dis_audit_count event_type project_id → number of audit rows of that type
# for the project, paging through /api/v1/audit (newest first) so a long
# run_all cannot push the rows past the first page.
_dis_audit_count() {
    local page=1 total=0 body n rows
    while [ "$page" -le 100 ]; do
        body=$(api_get "/api/v1/audit?event_type=$1&per_page=200&page=${page}" 2>/dev/null || true)
        rows=$(jq '.data | length' <<<"$body" 2>/dev/null || echo 0)
        n=$(jq --argjson p "$2" '[.data[]? | select(.project_id == $p)] | length' <<<"$body" 2>/dev/null || echo 0)
        total=$((total + ${n:-0}))
        [ "${rows:-0}" -lt 200 ] && break
        page=$((page + 1))
    done
    echo "$total"
}

# _dis_enabled pid → "true" / "false" / "" (GET /projects/{id})
_dis_enabled() {
    api_jq "/api/v1/projects/$1" '.enabled' 2>/dev/null || true
}

test_disabled_projects() {
    log_section "Disabled projects (#403 G8)"
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" != "true" ] || [ -z "${SGW_PROXY_TOKEN:-}" ]; then
        log_skip "Disabled projects: needs proxy auth (the project comes from the Basic-auth user)"
        return 0
    fi

    local la lb pa pb
    la=$(e2e_unique_label "dis-a")
    lb=$(e2e_unique_label "dis-b")
    pa=$(e2e_project_id "$la")
    pb=$(e2e_project_id "$lb")
    if [ -z "$pa" ] || [ -z "$pb" ]; then
        log_fail "Disabled projects: could not create projects ${la}/${lb}"
        return 0
    fi
    assert_eq "Disabled projects: new project A is enabled" "true" "$(_dis_enabled "$pa")"

    # Typosquat names (ed=1/transposition of popular npm packages).
    local url1="${E2E_NPM_URL}/lodsah" url2="${E2E_NPM_URL}/axois"
    local out
    out=$(e2e_gate_outcome "$la" GET "$url1")
    e2e_assert_blocked "Disabled projects: A is blocked on 'lodsah' before any override" "$out"

    local allow1
    allow1=$(e2e_create_override "$pa" npm lodsah allow)
    if [ -z "$allow1" ]; then
        log_fail "Disabled projects: could not create A's ALLOW for 'lodsah'"
        return 0
    fi
    e2e_assert_passed "Disabled projects: A passes 'lodsah' with its ALLOW (enabled)" \
        "$(e2e_gate_outcome "$la" GET "$url1")"
    e2e_assert_blocked "Disabled projects: B stays blocked on 'lodsah' (enabled A)" \
        "$(e2e_gate_outcome "$lb" GET "$url1")"

    # --- Disable A -----------------------------------------------------------
    local code
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X DELETE "${E2E_ADMIN_URL}/api/v1/projects/${pa}" || true)
    assert_eq "Disabled projects: DELETE /projects/{id} returns 204" "204" "$code"
    assert_eq "Disabled projects: A reports enabled=false" "false" "$(_dis_enabled "$pa")"
    local listed
    listed=$(api_get "/api/v1/projects" 2>/dev/null | jq -r --argjson p "$pa" '.projects[]? | select(.id == $p) | .enabled' || true)
    assert_eq "Disabled projects: project list shows A disabled" "false" "$listed"

    # A's own requests while disabled are refused as a disabled project
    # (#417). The typosquat alone is not enough: once A's ALLOW is ignored it
    # is a gate_block anyway, so a clean package must be refused too.
    assert_eq "Disabled projects: disabled A is refused on the typosquat 'lodsah'" \
        "project_disabled" "$(_dis_refusal "$la" "$url1")"
    assert_eq "Disabled projects: disabled A is refused on the clean package 'is-number'" \
        "project_disabled" "$(_dis_refusal "$la" "${E2E_NPM_URL}/is-number")"
    local dis_audit
    dis_audit=$(_dis_audit_count PROJECT_DISABLED "$pa")
    if [ "${dis_audit:-0}" -ge 1 ] 2>/dev/null; then
        log_pass "Disabled projects: the refusals are audited as PROJECT_DISABLED for A (${dis_audit})"
    else
        log_fail "Disabled projects: no PROJECT_DISABLED audit row for A (got '${dis_audit}')"
    fi
    e2e_assert_passed "Disabled projects: enabled B still gets the clean package 'is-number'" \
        "$(e2e_gate_outcome "$lb" GET "${E2E_NPM_URL}/is-number")"

    # Isolation holds while A is disabled.
    e2e_assert_blocked "Disabled projects: B stays blocked on 'lodsah' (A disabled)" \
        "$(e2e_gate_outcome "$lb" GET "$url1")"

    # No override can be created for a disabled project (#417).
    local code2 acount
    code2=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
        -H "Content-Type: application/json" \
        -d "$(jq -n --argjson p "$pa" '{project_id:$p, ecosystem:"npm", name:"axois", version:"", scope:"package", kind:"allow", reason:"e2e disabled project"}')" || true)
    assert_eq "Disabled projects: POST /overrides on disabled A returns 409" "409" "$code2"
    code2=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/projects/${pa}/overrides" \
        -H "Content-Type: application/json" \
        -d '{"ecosystem":"npm","name":"axois","scope":"package","kind":"allow","reason":"e2e disabled project"}' || true)
    assert_eq "Disabled projects: POST /projects/{id}/overrides on disabled A returns 409" "409" "$code2"
    acount=$(api_get "/api/v1/overrides?project_id=${pa}&per_page=200" 2>/dev/null \
        | jq '[.data[]? | select(.name == "axois")] | length' || echo "")
    assert_eq "Disabled projects: no 'axois' override was written for disabled A" "0" "$acount"
    local bcount
    bcount=$(api_get "/api/v1/overrides?project_id=${pb}&per_page=200" 2>/dev/null \
        | jq '[.data[]? | select(.name == "axois" or .name == "lodsah")] | length' || echo "")
    assert_eq "Disabled projects: B lists none of A's overrides" "0" "$bcount"

    # --- Re-enable A ---------------------------------------------------------
    assert_eq "Disabled projects: PATCH enabled=true returns 200" "200" "$(_dis_set_enabled "$pa" true)"
    assert_eq "Disabled projects: A reports enabled=true again" "true" "$(_dis_enabled "$pa")"
    e2e_assert_passed "Disabled projects: A's ALLOW survives disable + enable" \
        "$(e2e_gate_outcome "$la" GET "$url1")"
    e2e_assert_blocked "Disabled projects: A stays blocked on 'axois' after enable (no ALLOW was created)" \
        "$(e2e_gate_outcome "$la" GET "$url2")"
    e2e_assert_blocked "Disabled projects: B stays blocked on 'lodsah' after A is re-enabled" \
        "$(e2e_gate_outcome "$lb" GET "$url1")"
    e2e_assert_blocked "Disabled projects: B stays blocked on 'axois' after A is re-enabled" \
        "$(e2e_gate_outcome "$lb" GET "$url2")"

    # PATCH enabled=false disables like DELETE.
    assert_eq "Disabled projects: PATCH enabled=false returns 200" "200" "$(_dis_set_enabled "$pb" false)"
    assert_eq "Disabled projects: B reports enabled=false after PATCH" "false" "$(_dis_enabled "$pb")"
    assert_eq "Disabled projects: B disabled via PATCH is refused" \
        "project_disabled" "$(_dis_refusal "$lb" "${E2E_NPM_URL}/is-number")"
    e2e_assert_passed "Disabled projects: disabling B leaves A's ALLOW in place" \
        "$(e2e_gate_outcome "$la" GET "$url1")"
    _dis_set_enabled "$pb" true >/dev/null

    # Unknown project id.
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X DELETE "${E2E_ADMIN_URL}/api/v1/projects/999999999" || true)
    assert_eq "Disabled projects: DELETE of an unknown project returns 404" "404" "$code"

    # Cleanup: revoke so test_override_migration (041) copies nothing.
    e2e_revoke_override "$allow1" >/dev/null
    return 0
}
