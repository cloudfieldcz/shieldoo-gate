#!/usr/bin/env bash
# test_license_per_project.sh — per-project license-release flow (ADR-008,
# ADR-023). Self-provisioning: two fresh projects A and B, both with a project
# license policy that blocks BSD-3-Clause, so npm 'qs' is license-blocked in
# both.
#   1. A's blocked attempt shows up as BLOCKED_LICENSE in A's artifact list.
#   2. Release without a project returns 400 (there is no global release).
#   3. POST /projects/A/overrides creates an ALLOW row (201); A is served,
#      B (same policy, no override) stays blocked.
#   4. GET /projects/A/overrides lists the row; B's list does not.
#   5. Revoke → A is blocked again and the decision is BLOCKED_LICENSE. There
#      is no global allow any more that could shadow the revoke (ADR-023), so
#      this is a hard assertion.
#
# Sourced by run_all.sh after test_license_policy.sh (uses _lic_* helpers);
# do NOT set -e here.

test_license_per_project() {
    log_section "License: per-project Release flow + override visibility"
    _lic_should_run "License per-project" || return 0

    local label_a label_b pid_a pid_b
    label_a=$(e2e_unique_label lic-pp-a)
    label_b=$(e2e_unique_label lic-pp-b)
    if ! pid_a=$(_lic_create_project "$label_a" "BSD-3-Clause"); then
        log_fail "License per-project: project A setup failed (${pid_a})"
        return
    fi
    if ! pid_b=$(_lic_create_project "$label_b" "BSD-3-Clause"); then
        log_fail "License per-project: project B setup failed (${pid_b})"
        return
    fi

    local url="${E2E_NPM_URL}/qs/-/qs-6.13.0.tgz"
    _lic_assert_artifact "License per-project" "$label_a" "$url" "403" "A: BSD-3-Clause 'qs-6.13.0.tgz' (blocked by A's policy)"
    _lic_assert_artifact "License per-project" "$label_b" "$url" "403" "B: BSD-3-Clause 'qs-6.13.0.tgz' (blocked by B's policy)"
    sleep 2  # debounced audit writer feeds the project artifact list

    # Step 1: the blocked attempt is listed for A.
    local list art_id art_ver
    list=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/artifacts" || true)
    art_id=$(printf '%s' "$list" | jq -r '[.artifacts[]? | select(.name == "qs" and .decision == "BLOCKED_LICENSE")][0].id // empty' || true)
    art_ver=$(printf '%s' "$list" | jq -r '[.artifacts[]? | select(.name == "qs" and .decision == "BLOCKED_LICENSE")][0].version // empty' || true)
    if [ -z "$art_ver" ]; then
        log_fail "License per-project: 'qs' not listed as BLOCKED_LICENSE for project A"
        return
    fi
    log_pass "License per-project: 'qs ${art_ver}' listed as BLOCKED_LICENSE for project A"

    # Step 2: a release without project_id is refused.
    if [ -n "$art_id" ]; then
        local code
        code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$art_id")/release" \
            -H "Content-Type: application/json" -d '{}' || true)
        assert_eq "License per-project: release without project_id returns 400" "400" "$code"
    else
        log_fail "License per-project: BLOCKED_LICENSE row has no artifact id"
    fi

    # Step 3: per-project ALLOW for A.
    local resp oid
    resp=$(mktemp)
    code=$(admin_curl -s -o "$resp" -w "%{http_code}" -X POST \
        "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/overrides" -H "Content-Type: application/json" \
        -d "$(jq -n --arg v "$art_ver" '{ecosystem:"npm", name:"qs", version:$v, scope:"version", kind:"allow", reason:"e2e per-project release"}')" || true)
    oid=$(jq -r '.id // empty' <"$resp" 2>/dev/null || true)
    rm -f "$resp"
    assert_eq "License per-project: project override create returns 201" "201" "$code"
    if [ "$oid" = "0" ]; then
        # Known defect: the handler reads the new id with LastInsertId, which
        # PostgreSQL does not support, so the response carries id 0
        # (internal/api/project_overrides.go). Resolve the id from the list.
        log_skip "License per-project: create response id is 0 on PostgreSQL (known defect); resolving it from the list"
        oid=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/overrides" \
            | jq -r --arg v "$art_ver" '[.items[]? | select(.name == "qs" and .version == $v and .revoked == false)][0].id // empty' || true)
    fi
    if [ -z "$oid" ]; then
        log_fail "License per-project: no override id returned"
        return
    fi
    _lic_assert_artifact "License per-project" "$label_a" "$url" "200" "A: 'qs' served under A's override"
    _lic_assert_artifact "License per-project" "$label_b" "$url" "403" "B: 'qs' still blocked (A's override does not apply to B)"

    # Step 4: listings.
    assert_eq "License per-project: override visible in A's override list" "1" \
        "$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/overrides" | jq --argjson id "$oid" '[.items[]? | select(.id == $id)] | length' || true)"
    assert_eq "License per-project: override not in B's override list" "0" \
        "$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects/${pid_b}/overrides" | jq --argjson id "$oid" '[.items[]? | select(.id == $id)] | length' || true)"
    assert_eq "License per-project: A's artifact list shows WHITELISTED" "WHITELISTED" \
        "$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/artifacts" | jq -r '[.artifacts[]? | select(.name == "qs")][0].decision // empty' || true)"

    # Step 5: revoke → fail shut.
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST \
        "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/overrides/${oid}/revoke" \
        -H "Content-Type: application/json" -d '{"reason":"e2e cleanup"}' || true)
    assert_eq "License per-project: revoke returns 200" "200" "$code"
    local revoked
    revoked=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/overrides" \
        | jq -r --argjson id "$oid" '.items[]? | select(.id == $id) | .revoked' || true)
    case "$revoked" in
        true|1) log_pass "License per-project: revoke transitioned override to revoked" ;;
        *) log_fail "License per-project: revoke did not stick (revoked=${revoked})" ;;
    esac
    _lic_assert_artifact "License per-project" "$label_a" "$url" "403" "A: 'qs' blocked again after revoke"
    sleep 2
    assert_eq "License per-project: post-revoke decision is BLOCKED_LICENSE" "BLOCKED_LICENSE" \
        "$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/artifacts" | jq -r '[.artifacts[]? | select(.name == "qs")][0].decision // empty' || true)"
}
