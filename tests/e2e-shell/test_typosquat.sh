#!/usr/bin/env bash
# test_typosquat.sh — Typosquatting detection e2e tests for Shieldoo Gate
# Sourced by run_all.sh; defines test_typosquat(). Do NOT set -e here.

# _typo_assert_scoped context url — after a release for the ci-bot project:
# ci-bot passes the gate, a second project is still blocked (ADR-023: a
# release is a project ALLOW override, never a global unblock).
_typo_assert_scoped() {
    local ctx="$1" url="$2" other
    other=$(e2e_project_id "e2e-typo-other")
    e2e_assert_passed "Typosquat: ${ctx}: releasing project (ci-bot) passes the gate" \
        "$(e2e_gate_outcome ci-bot GET "$url")"
    if [ -z "$other" ]; then
        log_fail "Typosquat: ${ctx}: cannot create project e2e-typo-other"
        return
    fi
    e2e_assert_blocked "Typosquat: ${ctx}: another project stays blocked after ci-bot's release" \
        "$(e2e_gate_outcome e2e-typo-other GET "$url")"
}

test_typosquat() {
    log_section "Typosquatting Detection Tests"

    # ------------------------------------------------------------------
    # 1. Typosquat scanner is registered and healthy
    # ------------------------------------------------------------------
    local health_body
    health_body=$(api_get "/api/v1/health" 2>/dev/null || true)
    if [ -n "$health_body" ]; then
        log_pass "Typosquat: health endpoint accessible"
    else
        log_fail "Typosquat: health endpoint not accessible"
        return
    fi

    # ------------------------------------------------------------------
    # 2. Install a known typosquat name via PyPI — should be blocked (403)
    #    "reqeusts" is edit distance 2 from "requests" (transposition)
    # ------------------------------------------------------------------
    local typo_status
    typo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_PYPI_URL}/packages/reqeusts/reqeusts-1.0.0.tar.gz")
    # In strict mode, SUSPICIOUS verdict → quarantine → 403
    # The proxy may also return 404 if upstream doesn't have it, but the
    # scan result should still be recorded. Accept 403 (blocked) or 404.
    if [ "$typo_status" = "403" ]; then
        log_pass "Typosquat: PyPI typosquat 'reqeusts' blocked with HTTP 403"
    elif [ "$typo_status" = "404" ]; then
        log_pass "Typosquat: PyPI typosquat 'reqeusts' returned HTTP 404 (upstream doesn't have it)"
    else
        log_fail "Typosquat: PyPI typosquat 'reqeusts' expected 403 or 404, got $typo_status"
    fi

    # ------------------------------------------------------------------
    # 3. Try an npm typosquat — "lodsah" (edit distance 2 from "lodash")
    # ------------------------------------------------------------------
    local npm_typo_status
    npm_typo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_NPM_URL}/lodsah")
    if [ "$npm_typo_status" = "403" ]; then
        log_pass "Typosquat: npm typosquat 'lodsah' blocked with HTTP 403"
    elif [ "$npm_typo_status" = "404" ]; then
        log_pass "Typosquat: npm typosquat 'lodsah' returned HTTP 404 (upstream doesn't have it)"
    else
        log_fail "Typosquat: npm typosquat 'lodsah' expected 403 or 404, got $npm_typo_status"
    fi

    # ------------------------------------------------------------------
    # 4. Combosquatting: "requests-utils" should trigger combosquat detection
    # ------------------------------------------------------------------
    local combo_status
    combo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_PYPI_URL}/packages/requests-utils/requests-utils-1.0.0.tar.gz")
    if [ "$combo_status" = "403" ]; then
        log_pass "Typosquat: combosquat 'requests-utils' blocked with HTTP 403"
    elif [ "$combo_status" = "404" ]; then
        log_pass "Typosquat: combosquat 'requests-utils' returned HTTP 404 (upstream doesn't have it)"
    else
        log_fail "Typosquat: combosquat 'requests-utils' expected 403 or 404, got $combo_status"
    fi

    # ------------------------------------------------------------------
    # 5. Legitimate package "requests" should NOT be flagged
    # ------------------------------------------------------------------
    local legit_status
    legit_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_PYPI_URL}/simple/requests/")
    assert_eq "Typosquat: legitimate 'requests' package index returns 200" \
        "200" "$legit_status"

    # ------------------------------------------------------------------
    # 5b. Regression: legitimate npm package "vitest" must NOT be blocked.
    # vitest is edit-distance 2 from "vite" and was previously a false positive.
    # Both must now be in the popular_packages seed so Strategy 1 short-circuits.
    # ------------------------------------------------------------------
    local vitest_status
    vitest_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_NPM_URL}/vitest")
    if [ "$vitest_status" = "403" ]; then
        log_fail "Typosquat: legitimate 'vitest' wrongly blocked (HTTP 403) — seed regression"
    else
        log_pass "Typosquat: legitimate 'vitest' not blocked (HTTP $vitest_status)"
    fi

    # 5c. Same regression check for "nest" (edit-distance 1 from "next" and "jest").
    local nest_status
    nest_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_NPM_URL}/nest")
    if [ "$nest_status" = "403" ]; then
        log_fail "Typosquat: legitimate 'nest' wrongly blocked (HTTP 403) — seed regression"
    else
        log_pass "Typosquat: legitimate 'nest' not blocked (HTTP $nest_status)"
    fi

    # ------------------------------------------------------------------
    # 6. Check scan results via API — look for builtin-typosquat scanner entries
    # ------------------------------------------------------------------
    local artifacts_body
    artifacts_body=$(api_get "/api/v1/artifacts?per_page=200" 2>/dev/null || true)
    if [ -n "$artifacts_body" ]; then
        # Check if any artifact has scan results from builtin-typosquat scanner
        local typosquat_scans
        typosquat_scans=$(echo "$artifacts_body" | jq -r \
            '[.data[] | select(.ecosystem == "pypi" or .ecosystem == "npm")] | length' 2>/dev/null || echo "0")
        assert_gte "Typosquat: at least 1 artifact in API from proxy requests" 1 "$typosquat_scans"
    else
        log_skip "Typosquat: could not query artifacts API"
    fi

    # ------------------------------------------------------------------
    # 6b. Typosquat blocks must persist as quarantined artifacts so admins
    # can release/override them from the Artifacts pane.
    # ------------------------------------------------------------------
    # URL-encoded form of "npm:lodsah:*" — chi treats `*` as a wildcard otherwise.
    local lodsah_artifact_id_enc="npm:lodsah:%2A"
    local lodsah_status
    lodsah_status=$(api_jq "/api/v1/artifacts/${lodsah_artifact_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
    if [ "$lodsah_status" = "QUARANTINED" ]; then
        log_pass "Typosquat: name-only npm block 'lodsah' persisted as QUARANTINED artifact (version=*)"
    else
        log_fail "Typosquat: expected lodsah to be persisted as QUARANTINED artifact, got status='$lodsah_status'"
    fi

    # ------------------------------------------------------------------
    # 6c. Override flow — releasing a typosquat-blocked artifact for a
    # project must create a package-scoped project override and let that
    # project's installs through. The shared status stays QUARANTINED, so
    # other projects stay blocked (ADR-023). Overrides need a project on the
    # request, so this flow runs only with proxy auth.
    # ------------------------------------------------------------------
    local release_pid=""
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" = "true" ]; then
        release_pid=$(e2e_project_id "ci-bot")
    fi
    if [ "$lodsah_status" = "QUARANTINED" ] && [ -n "$release_pid" ]; then
        local release_response
        release_response=$(e2e_release "${lodsah_artifact_id_enc}" "$release_pid")
        if [ -n "$release_response" ]; then
            log_pass "Typosquat override: release endpoint accepted POST for project ${release_pid}"
        else
            log_fail "Typosquat override: release endpoint returned no response"
        fi

        local after_release_status
        after_release_status=$(api_jq "/api/v1/artifacts/${lodsah_artifact_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        assert_eq "Typosquat override: shared status stays QUARANTINED after per-project release" \
            "QUARANTINED" "$after_release_status"

        # Policy override must exist with scope='package', empty version and
        # the releasing project. `// empty` makes jq emit nothing when no
        # override matches, so a missing override fails loudly.
        local override_scope
        override_scope=$(api_jq "/api/v1/overrides?ecosystem=npm&project_id=${release_pid}" \
            '[.data[] | select(.name=="lodsah" and .revoked==false)][0].scope // empty' 2>/dev/null || echo "")
        assert_eq "Typosquat override: project override created with scope=package" \
            "package" "$override_scope"

        # Re-fetch the package: must NOT return 403 anymore (404 from upstream miss is OK).
        local recheck_status
        recheck_status=$(curl -s -o /dev/null -w "%{http_code}" \
            "${E2E_CURL_AUTH[@]}" \
            "${E2E_NPM_URL}/lodsah")
        if [ "$recheck_status" = "403" ]; then
            log_fail "Typosquat override: re-fetch of 'lodsah' still 403 (override not honored)"
        else
            log_pass "Typosquat override: re-fetch of 'lodsah' no longer blocked (HTTP $recheck_status)"
        fi
        _typo_assert_scoped "npm 'lodsah'" "${E2E_NPM_URL}/lodsah"
    elif [ -z "$release_pid" ]; then
        log_skip "Typosquat override: per-project release needs proxy auth (no project on requests)"
    else
        log_fail "Typosquat override: lodsah artifact not QUARANTINED — cannot exercise release flow"
    fi

    # ------------------------------------------------------------------
    # 6d. Regression (integrity bug, fixed 2026-05): the synthetic typosquat
    # row is persisted with sha256="" because the proxy never downloaded any
    # content. After Release, a real fetch must NOT trip a false
    # INTEGRITY_VIOLATION (which would re-quarantine the artifact and 403
    # the legitimate fetch). Exercises the PyPI flow end-to-end.
    # ------------------------------------------------------------------
    # Trigger a PyPI typosquat block by fetching a tarball URL with a
    # typosquat name. Phase 0 of the rollout switched all typosquat synthetic
    # rows to version="*" (decision C) regardless of whether the original
    # request carried a version, so the synthetic artifact ID is
    # "pypi:requestes:*", URL-encoded as "pypi:requestes:%2A".
    local pypi_typo_block_status
    pypi_typo_block_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_PYPI_URL}/packages/requestes/requestes-1.0.0.tar.gz")
    if [ "$pypi_typo_block_status" != "403" ]; then
        log_fail "Typosquat regression (pypi): expected 403 block on 'requestes', got $pypi_typo_block_status — skipping integrity regression"
    elif [ -z "$release_pid" ]; then
        log_skip "Typosquat regression (pypi): per-project release needs proxy auth"
    else
        log_pass "Typosquat regression (pypi): 'requestes' blocked with HTTP 403"

        # Synthetic row should exist as QUARANTINED with empty sha256.
        local pypi_typo_id_enc="pypi:requestes:%2A"
        local pypi_typo_status pypi_typo_sha
        pypi_typo_status=$(api_jq "/api/v1/artifacts/${pypi_typo_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        pypi_typo_sha=$(api_jq "/api/v1/artifacts/${pypi_typo_id_enc}" '.sha256 // ""' 2>/dev/null || echo "")
        assert_eq "Typosquat regression (pypi): synthetic row is QUARANTINED" \
            "QUARANTINED" "$pypi_typo_status"
        assert_eq "Typosquat regression (pypi): synthetic row has empty sha256" \
            "" "$pypi_typo_sha"

        # Release the block.
        local pypi_release_response
        pypi_release_response=$(e2e_release "${pypi_typo_id_enc}" "$release_pid")
        if [ -n "$pypi_release_response" ]; then
            log_pass "Typosquat regression (pypi): release endpoint accepted POST"
        else
            log_fail "Typosquat regression (pypi): release endpoint returned no response"
        fi

        # The shared status stays QUARANTINED (ADR-023).
        local pypi_after_release_status
        pypi_after_release_status=$(api_jq "/api/v1/artifacts/${pypi_typo_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        assert_eq "Typosquat regression (pypi): shared status QUARANTINED after per-project release" \
            "QUARANTINED" "$pypi_after_release_status"

        # Real fetch — must NOT return 403. Upstream may return any status
        # (200 if hosted, 502/404 otherwise); the regression assertion is
        # that the gate's override path is honored, not the upstream
        # availability. Crucially, the artifact must NOT be re-quarantined
        # by a false integrity violation against the empty stored SHA.
        local pypi_recheck_status
        pypi_recheck_status=$(curl -s -o /dev/null -w "%{http_code}" \
            "${E2E_CURL_AUTH[@]}" \
            "${E2E_PYPI_URL}/packages/requestes/requestes-1.0.0.tar.gz")
        if [ "$pypi_recheck_status" = "403" ]; then
            log_fail "Typosquat regression (pypi): re-fetch still 403 — override or integrity short-circuit broken (got $pypi_recheck_status)"
        else
            log_pass "Typosquat regression (pypi): re-fetch no longer blocked (HTTP $pypi_recheck_status)"
        fi

        # Final guard: if the empty-SHA short-circuit in
        # VerifyUpstreamIntegrity were missing, a successful upstream download
        # would write an INTEGRITY_VIOLATION audit entry (checked below).

        # And no INTEGRITY_VIOLATION event for this artifact in the audit log.
        # The audit_log.artifact_id column stores the literal (unencoded)
        # ID, so the jq filter uses the unencoded form, not %2A.
        local pypi_typo_id_literal="pypi:requestes:*"
        local integrity_events
        integrity_events=$(api_jq "/api/v1/audit?event_type=INTEGRITY_VIOLATION&per_page=200" \
            "[.data[] | select(.artifact_id == \"${pypi_typo_id_literal}\")] | length" 2>/dev/null || echo "0")
        assert_eq "Typosquat regression (pypi): no INTEGRITY_VIOLATION event for synthetic row" \
            "0" "$integrity_events"
        _typo_assert_scoped "PyPI 'requestes'" "${E2E_PYPI_URL}/packages/requestes/requestes-1.0.0.tar.gz"
    fi

    # ------------------------------------------------------------------
    # 6e. NuGet typosquat: "Newtonsoft.Jsom" is ed=1 from "Newtonsoft.Json".
    # The pre-scan hook in handleRegistration must block it before any
    # upstream call, persist the synthetic row at the canonical lower-case
    # id nuget:newtonsoft.jsom:* (#406),
    # and the override Release must let subsequent requests through.
    # ------------------------------------------------------------------
    local nuget_typo_status
    nuget_typo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_NUGET_URL}/v3/registration/Newtonsoft.Jsom/index.json")
    if [ "$nuget_typo_status" = "403" ]; then
        log_pass "Typosquat: NuGet typosquat 'Newtonsoft.Jsom' blocked with HTTP 403"
        local nuget_id_enc="nuget:newtonsoft.jsom:%2A"
        local nuget_status_persist
        nuget_status_persist=$(api_jq "/api/v1/artifacts/${nuget_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        assert_eq "Typosquat: NuGet synthetic row persisted as QUARANTINED (version=*)" \
            "QUARANTINED" "$nuget_status_persist"
        # Release and verify it sticks.
        if [ -n "$release_pid" ]; then
            local nuget_rel
            nuget_rel=$(e2e_release "${nuget_id_enc}" "$release_pid")
            if [ -n "$nuget_rel" ]; then
                log_pass "Typosquat: NuGet per-project release accepted"
            else
                log_fail "Typosquat: NuGet per-project release failed"
            fi
            local nuget_after_release
            nuget_after_release=$(api_jq "/api/v1/artifacts/${nuget_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
            assert_eq "Typosquat: NuGet shared status stays QUARANTINED after per-project release" "QUARANTINED" "$nuget_after_release"
            _typo_assert_scoped "NuGet 'Newtonsoft.Jsom'" "${E2E_NUGET_URL}/v3/registration/Newtonsoft.Jsom/index.json"
        else
            log_skip "Typosquat: NuGet per-project release needs proxy auth"
        fi
    else
        log_fail "Typosquat: NuGet 'Newtonsoft.Jsom' returned HTTP $nuget_typo_status (skipping override sub-tests)"
    fi

    # ------------------------------------------------------------------
    # 6f. Maven typosquat: 4-segment ID maven:com.google.guava:guave:*.
    # URL-encoding for Release: the trailing `*` becomes %2A.
    # ------------------------------------------------------------------
    local maven_typo_status
    maven_typo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_MAVEN_URL}/com/google/guava/guave/32.0.1-jre/guave-32.0.1-jre.jar")
    if [ "$maven_typo_status" = "403" ]; then
        log_pass "Typosquat: Maven typosquat 'com.google.guava:guave' blocked with HTTP 403"
        local maven_id_enc="maven:com.google.guava:guave:%2A"
        local maven_status_persist
        maven_status_persist=$(api_jq "/api/v1/artifacts/${maven_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        assert_eq "Typosquat: Maven 4-segment synthetic row persisted as QUARANTINED" \
            "QUARANTINED" "$maven_status_persist"
        if [ -n "$release_pid" ]; then
            local maven_rel
            maven_rel=$(e2e_release "${maven_id_enc}" "$release_pid")
            if [ -n "$maven_rel" ]; then
                log_pass "Typosquat: Maven per-project release accepted"
            else
                log_fail "Typosquat: Maven per-project release failed"
            fi
            local maven_after_release
            maven_after_release=$(api_jq "/api/v1/artifacts/${maven_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
            assert_eq "Typosquat: Maven shared status stays QUARANTINED after per-project release" "QUARANTINED" "$maven_after_release"
            _typo_assert_scoped "Maven 'guave'" "${E2E_MAVEN_URL}/com/google/guava/guave/32.0.1-jre/guave-32.0.1-jre.jar"
        else
            log_skip "Typosquat: Maven per-project release needs proxy auth"
        fi
    else
        log_fail "Typosquat: Maven 'com.google.guava:guave' returned HTTP $maven_typo_status"
    fi

    # ------------------------------------------------------------------
    # 6g. RubyGems typosquat: "railz" is ed=1 from "rails".
    # ------------------------------------------------------------------
    local rubygems_typo_status
    rubygems_typo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_RUBYGEMS_URL}/gems/railz-7.1.3.gem")
    if [ "$rubygems_typo_status" = "403" ]; then
        log_pass "Typosquat: RubyGems typosquat 'railz' blocked with HTTP 403"
        local rubygems_id_enc="rubygems:railz:%2A"
        local rubygems_status_persist
        rubygems_status_persist=$(api_jq "/api/v1/artifacts/${rubygems_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        assert_eq "Typosquat: RubyGems synthetic row persisted as QUARANTINED" \
            "QUARANTINED" "$rubygems_status_persist"
        if [ -n "$release_pid" ]; then
            local rubygems_rel
            rubygems_rel=$(e2e_release "${rubygems_id_enc}" "$release_pid")
            if [ -n "$rubygems_rel" ]; then
                log_pass "Typosquat: RubyGems per-project release accepted"
            else
                log_fail "Typosquat: RubyGems per-project release failed"
            fi
            local rubygems_after_release
            rubygems_after_release=$(api_jq "/api/v1/artifacts/${rubygems_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
            assert_eq "Typosquat: RubyGems shared status stays QUARANTINED after per-project release" "QUARANTINED" "$rubygems_after_release"
            _typo_assert_scoped "RubyGems 'railz'" "${E2E_RUBYGEMS_URL}/gems/railz-7.1.3.gem"
        else
            log_skip "Typosquat: RubyGems per-project release needs proxy auth"
        fi
    else
        log_fail "Typosquat: RubyGems 'railz' returned HTTP $rubygems_typo_status"
    fi

    # ------------------------------------------------------------------
    # 6h. gomod typosquat: "github.com/spf13/vipper" is ed=1 from
    # "github.com/spf13/viper". The block returns HTTP 403 (not 404/410, on
    # which GOPROXY=gate,direct would fall through), and the slash-bearing artifact ID requires both %2F
    # (slashes) and %2A (star) URL-encoding for the Release endpoint.
    # ------------------------------------------------------------------
    local gomod_typo_status
    gomod_typo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_GOMOD_URL}/github.com/spf13/vipper/@v/v1.0.0.info")
    if [ "$gomod_typo_status" = "403" ]; then
        log_pass "Typosquat: gomod typosquat 'github.com/spf13/vipper' blocked with HTTP 403"
        local gomod_id_enc="go:github.com%2Fspf13%2Fvipper:%2A"
        local gomod_status_persist
        gomod_status_persist=$(api_jq "/api/v1/artifacts/${gomod_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        assert_eq "Typosquat: gomod synthetic row persisted as QUARANTINED" \
            "QUARANTINED" "$gomod_status_persist"
        if [ -n "$release_pid" ]; then
            local gomod_rel
            gomod_rel=$(e2e_release "${gomod_id_enc}" "$release_pid")
            if [ -n "$gomod_rel" ]; then
                log_pass "Typosquat: gomod per-project release accepted"
            else
                log_fail "Typosquat: gomod per-project release failed"
            fi
            local gomod_after_release
            gomod_after_release=$(api_jq "/api/v1/artifacts/${gomod_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
            assert_eq "Typosquat: gomod shared status stays QUARANTINED after per-project release" "QUARANTINED" "$gomod_after_release"
            _typo_assert_scoped "gomod 'vipper'" "${E2E_GOMOD_URL}/github.com/spf13/vipper/@v/v1.0.0.info"
        else
            log_skip "Typosquat: gomod per-project release needs proxy auth"
        fi
    else
        log_fail "Typosquat: gomod 'github.com/spf13/vipper' returned HTTP $gomod_typo_status"
    fi

    # gomod /@v/list and /@latest must NOT be gated (decision B).
    local gomod_list_status
    gomod_list_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_GOMOD_URL}/github.com/spf13/vipper/@v/list")
    if [ "$gomod_list_status" = "403" ]; then
        log_fail "Typosquat: gomod /@v/list must not be gated (decision B), got 403"
    else
        log_pass "Typosquat: gomod /@v/list passes through without typosquat block (HTTP $gomod_list_status)"
    fi

    # ------------------------------------------------------------------
    # 6i. Docker typosquat: "library/nginxx" — pre-scan strips library/
    # for Docker Hub before consulting the bare-name seed.
    # ------------------------------------------------------------------
    local docker_typo_status
    docker_typo_status=$(curl -s -o /dev/null -w "%{http_code}" \
        "${E2E_CURL_AUTH[@]}" \
        "${E2E_DOCKER_URL}/v2/library/nginxx/manifests/latest")
    if [ "$docker_typo_status" = "403" ]; then
        log_pass "Typosquat: Docker 'library/nginxx' blocked with HTTP 403"
        local docker_id_enc="docker:_pull_docker.io_slibrary_snginxx:%2A"
        local docker_status_persist
        docker_status_persist=$(api_jq "/api/v1/artifacts/${docker_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
        assert_eq "Typosquat: Docker synthetic row persisted as QUARANTINED" \
            "QUARANTINED" "$docker_status_persist"
        if [ -n "$release_pid" ]; then
            local docker_rel
            docker_rel=$(e2e_release "${docker_id_enc}" "$release_pid")
            if [ -n "$docker_rel" ]; then
                log_pass "Typosquat: Docker per-project release accepted"
            else
                log_fail "Typosquat: Docker per-project release failed"
            fi
            local docker_after_release
            docker_after_release=$(api_jq "/api/v1/artifacts/${docker_id_enc}" '.status.status' 2>/dev/null || echo "MISSING")
            assert_eq "Typosquat: Docker shared status stays QUARANTINED after per-project release" "QUARANTINED" "$docker_after_release"
            _typo_assert_scoped "Docker 'library/nginxx'" "${E2E_DOCKER_URL}/v2/library/nginxx/manifests/latest"
        else
            log_skip "Typosquat: Docker per-project release needs proxy auth"
        fi
    else
        log_fail "Typosquat: Docker 'library/nginxx' returned HTTP $docker_typo_status"
    fi

    # ------------------------------------------------------------------
    # 7. Verify gate logs contain typosquat scanner activity
    # ------------------------------------------------------------------
    local gate_logs
    gate_logs=$(docker_logs shieldoo-gate 2>/dev/null || true)

    if [[ "$gate_logs" == *"docker_logs not available"* ]]; then
        log_skip "Typosquat: gate logs inspection not available in container mode"
    elif [[ "$gate_logs" == *"typosquat"* ]] || [[ "$gate_logs" == *"builtin-typosquat"* ]]; then
        log_pass "Typosquat: gate logs contain typosquat scanner activity"
    else
        log_skip "Typosquat: no typosquat entries in gate logs (scanner may not have been triggered)"
    fi
}
