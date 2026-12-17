#!/usr/bin/env bash
# test_version_diff.sh — Version diff analysis e2e tests for Shieldoo Gate
# Sourced by run_all.sh; defines test_version_diff(). Do NOT set -e here.

test_version_diff() {
    log_section "Version Diff Analysis Tests"

    # Without AI the bridge answers UNKNOWN for every artifact that has a
    # cached earlier version. config-init (docker-compose.e2e.yml) then runs
    # the gate with version-diff best_effort, so the scanner error fails open
    # and the artifact is served. With AI on, version-diff is required as in
    # PROD. Earlier suites (test_pypi) cache six 1.17.0, so six 1.16.0 has a
    # baseline here.
    if [ "${AI_SCANNER_ENABLED:-false}" != "true" ]; then
        local cached_six wheel_path status
        cached_six=$(api_jq "/api/v1/artifacts?ecosystem=pypi&per_page=200" \
            '[.data[] | select(.name == "six" and .version != "1.16.0")] | length' 2>/dev/null || echo 0)
        if [ "${cached_six:-0}" -lt 1 ]; then
            log_skip "VersionDiff: AI disabled and no cached six baseline; LLM diff path runs in pass 4"
            return
        fi
        wheel_path=$(curl -sf "${E2E_CURL_AUTH[@]}" "${E2E_PYPI_URL}/simple/six/" \
            | grep -o 'href="[^"]*six-1\.16\.0-py2\.py3-none-any\.whl' | head -n1 | sed 's/^href="//')
        if [ -z "$wheel_path" ]; then
            log_fail "VersionDiff: six 1.16.0 wheel link not found on the gate simple page"
            return
        fi
        case "$wheel_path" in http*) ;; *) wheel_path="${E2E_PYPI_URL}${wheel_path}" ;; esac
        status=$(curl -s -o /dev/null -w "%{http_code}" "${E2E_CURL_AUTH[@]}" "$wheel_path")
        assert_eq "VersionDiff: AI disabled, best_effort version-diff with a baseline fails open (HTTP 200)" \
            "200" "$status"
        log_skip "VersionDiff: LLM diff path needs the AI scanner (AI_SCANNER_ENABLED=true, pass 4)"
        return
    fi

    # ------------------------------------------------------------------
    # 1. Install a package to establish a baseline version in cache
    #    Use "six" — small, stable, always available on PyPI.
    # ------------------------------------------------------------------
    local workdir
    workdir=$(mktemp -d)

    echo "six==1.16.0" > "$workdir/requirements.txt"
    pushd "$workdir" > /dev/null

    uv venv .venv --quiet 2>/dev/null
    if uv pip install \
            --python .venv/bin/python \
            --no-cache \
            --index-url "$(auth_url "${E2E_PYPI_URL}")/simple/" \
            -r requirements.txt \
            > install.log 2>&1; then
        log_pass "VersionDiff: baseline install of six==1.16.0 succeeded"
    else
        log_fail "VersionDiff: baseline install of six==1.16.0 failed"
        cat install.log >&2
        popd > /dev/null
        rm -rf "$workdir"
        return
    fi

    popd > /dev/null
    rm -rf "$workdir"

    # Brief pause to let scan pipeline finish processing the first version.
    sleep 3

    # ------------------------------------------------------------------
    # 2. Install a different version of the same package
    #    The version-diff scanner should compare against the cached baseline.
    # ------------------------------------------------------------------
    workdir=$(mktemp -d)

    echo "six==1.17.0" > "$workdir/requirements.txt"
    pushd "$workdir" > /dev/null

    uv venv .venv --quiet 2>/dev/null
    if uv pip install \
            --python .venv/bin/python \
            --no-cache \
            --index-url "$(auth_url "${E2E_PYPI_URL}")/simple/" \
            -r requirements.txt \
            > install.log 2>&1; then
        log_pass "VersionDiff: second install of six==1.17.0 succeeded"
    else
        # Version diff scanner may flag it, but six is clean so it should pass.
        # A 403 would mean false positive — still log it.
        log_fail "VersionDiff: second install of six==1.17.0 failed (check for false positive)"
        cat install.log >&2
    fi

    popd > /dev/null
    rm -rf "$workdir"

    # Brief pause for scan pipeline to process.
    sleep 3

    # ------------------------------------------------------------------
    # 3. Verify both versions are registered as artifacts
    # ------------------------------------------------------------------
    local six_artifacts
    six_artifacts=$(api_jq "/api/v1/artifacts?per_page=200" \
        '[.data[] | select(.ecosystem == "pypi" and .name == "six")] | length' 2>/dev/null || echo "0")
    assert_gte "VersionDiff: at least 2 versions of 'six' registered" 2 "$six_artifacts"

    # ------------------------------------------------------------------
    # 4. Check scan results for version-diff scanner entries
    #    Query scan results for the second version — should have version-diff result.
    # ------------------------------------------------------------------
    local second_artifact_id
    second_artifact_id=$(api_jq "/api/v1/artifacts?per_page=200" \
        '[.data[] | select(.ecosystem == "pypi" and .name == "six")] | sort_by(.cached_at) | last | .id' 2>/dev/null || echo "")

    if [ -n "$second_artifact_id" ] && [ "$second_artifact_id" != "null" ]; then
        local scan_results
        scan_results=$(api_get "/api/v1/artifacts/${second_artifact_id}/scan-results" 2>/dev/null || true)

        if [ -n "$scan_results" ]; then
            local has_vdiff
            has_vdiff=$(echo "$scan_results" | jq \
                '[.[] | select(.scanner_name == "version-diff")] | length' 2>/dev/null || echo "0")

            if [ "$has_vdiff" -gt 0 ]; then
                log_pass "VersionDiff: version-diff scanner produced scan result for six==1.17.0"

                # Check that the verdict is CLEAN (six is a legitimate update)
                local vdiff_verdict
                vdiff_verdict=$(echo "$scan_results" | jq -r \
                    '[.[] | select(.scanner_name == "version-diff")] | first | .verdict' 2>/dev/null || echo "")
                if [ "$vdiff_verdict" = "CLEAN" ]; then
                    log_pass "VersionDiff: version-diff verdict is CLEAN for legitimate update"
                elif [ "$vdiff_verdict" = "SUSPICIOUS" ]; then
                    log_fail "VersionDiff: version-diff verdict is SUSPICIOUS for legitimate six update (false positive)"
                else
                    log_pass "VersionDiff: version-diff verdict is '$vdiff_verdict'"
                fi
            else
                log_fail "VersionDiff: no version-diff scan result found for six==1.17.0"
            fi
        else
            log_fail "VersionDiff: could not fetch scan results for artifact $second_artifact_id"
        fi
    else
        log_fail "VersionDiff: could not find second version of six in artifacts API"
    fi

    # ------------------------------------------------------------------
    # 5. Verify gate logs contain version-diff scanner activity
    # ------------------------------------------------------------------
    local gate_logs
    gate_logs=$(docker_logs shieldoo-gate 2>/dev/null || true)

    if [[ "$gate_logs" == *"docker_logs not available"* ]]; then
        log_skip "VersionDiff: gate logs inspection not available in container mode"
    elif [[ "$gate_logs" == *"version-diff"* ]]; then
        log_pass "VersionDiff: gate logs contain version-diff scanner activity"
    else
        log_skip "VersionDiff: no version-diff entries in gate logs (scanner may not have had baseline)"
    fi

    # ------------------------------------------------------------------
    # 5b. When the AI bridge is enabled, assert the LLM path actually ran.
    #     The scanner emits "version-diff: ai scan completed" at INFO level
    #     only when the bridge returned a non-UNKNOWN verdict. With AI
    #     disabled the bridge returns UNKNOWN (fail-open) and that line
    #     never appears.
    # ------------------------------------------------------------------
    if [ "${AI_SCANNER_ENABLED:-false}" = "true" ]; then
        if [[ "$gate_logs" == *"docker_logs not available"* ]]; then
            log_skip "VersionDiff: gate logs unavailable; cannot assert AI path"
        elif [[ "$gate_logs" == *"version-diff: ai scan completed"* ]]; then
            log_pass "VersionDiff: AI bridge actually ran (LLM verdict observed in gate logs)"
        else
            log_fail "VersionDiff: AI_SCANNER_ENABLED=true but no 'ai scan completed' log line — AI path did not run"
        fi
    fi

    # ------------------------------------------------------------------
    # 6. Verify version-diff works for npm via API (skip npm install to
    #    avoid scan-pipeline latency issues in containerized E2E).
    #    test_npm already installs ms:2.1.3 and is-odd:3.0.1 — check
    #    that the version-diff scanner ran on at least one npm artifact.
    # ------------------------------------------------------------------
    local npm_vdiff_count
    npm_vdiff_count=$(api_jq "/api/v1/artifacts?per_page=200" \
        '[.data[] | select(.ecosystem == "npm")] | length' 2>/dev/null || echo "0")
    assert_gte "VersionDiff: at least 1 npm artifact registered from earlier tests" 1 "$npm_vdiff_count"

    # ------------------------------------------------------------------
    # 7. Idempotency: re-fetching the same (new, prev) pair must not
    #    re-invoke the LLM. The unique index on
    #    (artifact_id, previous_artifact, ai_model_used, ai_prompt_version)
    #    makes a second insert a no-op, and the cache-hit path skips the
    #    bridge entirely.
    # ------------------------------------------------------------------
    if [ "${AI_SCANNER_ENABLED:-false}" = "true" ] && [ -n "$second_artifact_id" ] && [ "$second_artifact_id" != "null" ]; then
        # Snapshot pre-state from gate log lines (each LLM call → one
        # "ai scan completed" line). Refresh logs each time.
        local before_count
        before_count=$(docker_logs shieldoo-gate 2>/dev/null \
            | grep -c "version-diff: ai scan completed" || true)

        # Re-fetch six==1.17.0 — already cached, no new artifact, no LLM.
        workdir=$(mktemp -d)
        echo "six==1.17.0" > "$workdir/requirements.txt"
        pushd "$workdir" > /dev/null
        uv venv .venv --quiet 2>/dev/null
        uv pip install \
                --python .venv/bin/python \
                --no-cache \
                --index-url "$(auth_url "${E2E_PYPI_URL}")/simple/" \
                -r requirements.txt \
                > install.log 2>&1 || true
        popd > /dev/null
        rm -rf "$workdir"

        # Settle window for any background scan dispatch.
        sleep 5

        local after_count
        after_count=$(docker_logs shieldoo-gate 2>/dev/null \
            | grep -c "version-diff: ai scan completed" || true)

        if [[ "$(docker_logs shieldoo-gate 2>/dev/null)" == *"docker_logs not available"* ]]; then
            log_skip "VersionDiff: idempotency check unavailable (no gate logs in this mode)"
        elif [ "$after_count" -le "$before_count" ]; then
            log_pass "VersionDiff: idempotency cache hit — LLM not re-invoked (count=${after_count})"
        else
            log_fail "VersionDiff: idempotency violated — LLM re-called on cached pair (before=${before_count} after=${after_count})"
        fi
    fi
}
