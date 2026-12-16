#!/usr/bin/env bash
# test_per_project_overrides.sh — two-project override scenario (#383, #384,
# ADR-023). Project A holds an override, project B does not. For a package
# (PyPI) and for a Docker image:
#   - ALLOW in A: A passes, B is blocked, and B's request does not change A.
#   - DENY in A:  A is blocked, B passes, and B's pull (which caches the
#                 artifact) does not unblock A — also on the Docker HEAD probe.
#
# The ALLOW cases use typosquat names, because the e2e rig has no upstream
# artifact that the scanners block deterministically. Such a name may not
# exist upstream, so "A passes" means the gate let the request through
# (2xx, or an upstream 401/404); a gate 403 fails, and a timeout, 5xx or
# upstream 403 also fails because it does not show the gate decision. The scanner-verdict path
# (shared QUARANTINED status) is covered in-process by
# internal/adapter/{docker,pypi}/per_project_override_test.go.
#
# Sourced by run_all.sh; do NOT set -e here.

_ppo_create_override() {
    # _ppo_create_override project_id ecosystem name kind → prints override id
    local pid="$1" eco="$2" name="$3" kind="$4"
    admin_curl -sf -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
        -H "Content-Type: application/json" \
        -d "$(jq -n --argjson p "$pid" --arg e "$eco" --arg n "$name" --arg k "$kind" \
            '{project_id:$p, ecosystem:$e, name:$n, scope:"package", kind:$k, reason:"e2e per-project override"}')" \
        2>/dev/null | jq -r '.id // empty'
}

_ppo_status() {
    # _ppo_status label method url [extra curl args...] → HTTP status code
    local label="$1" method="$2" url="$3"
    shift 3
    curl -s -o /dev/null -w "%{http_code}" --max-time 300 -X "$method" \
        -u "${label}:${SGW_PROXY_TOKEN}" "$@" "$url"
}

_ppo_gate_outcome() {
    # _ppo_gate_outcome label method url [extra curl args...] → one of:
    #   gate_403     the gate refused the request (403 with a gate error body,
    #                or any 403 on HEAD, which has no body)
    #   passed_<c>   the request got past the gate; <c> is the final status.
    #                404/401 mean the name does not exist (or needs auth)
    #                upstream — the gate let it through, which is what the
    #                ALLOW cases check.
    #   error_<c>    no usable answer (000 timeout, 5xx, upstream 403); the
    #                gate decision is unknown.
    local label="$1" method="$2" url="$3" body code
    shift 3
    body=$(mktemp)
    code=$(curl -s -o "$body" -w "%{http_code}" --max-time 300 -X "$method" \
        -u "${label}:${SGW_PROXY_TOKEN}" "$@" "$url")
    if [ "$code" = "403" ] && { [ "$method" = "HEAD" ] || jq -e '.error == "blocked" or .error == "quarantined"' <"$body" >/dev/null 2>&1; }; then
        echo "gate_403"
    elif [[ "$code" =~ ^(2..|3..|401|404)$ ]]; then
        echo "passed_${code}"
    else
        echo "error_${code}"
    fi
    rm -f "$body"
}

_ppo_assert_passed() {
    # _ppo_assert_passed name outcome → pass only when the gate let the
    # request through (see _ppo_gate_outcome).
    local name="$1" outcome="$2"
    case "$outcome" in
        passed_*) log_pass "${name} (${outcome})" ;;
        *) log_fail "${name}: expected the gate to pass, got ${outcome}" ;;
    esac
}

test_per_project_overrides() {
    log_section "Per-project overrides: two-project scenario (ADR-023)"

    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" != "true" ] || [ -z "${SGW_PROXY_TOKEN:-}" ]; then
        log_skip "Per-project overrides: need proxy auth (the project comes from the Basic-auth user)"
        return
    fi

    local label_a="e2e-ovr-a" label_b="e2e-ovr-b"
    local pid_a pid_b
    pid_a=$(e2e_project_id "$label_a")
    pid_b=$(e2e_project_id "$label_b")
    if [ -z "$pid_a" ] || [ -z "$pid_b" ]; then
        log_fail "Per-project overrides: cannot resolve projects ${label_a}/${label_b}"
        return
    fi

    # A request without a project must be refused by the override API.
    local noproj_code
    noproj_code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
        -H "Content-Type: application/json" \
        -d '{"ecosystem":"pypi","name":"requestes","scope":"package","reason":"e2e"}')
    assert_eq "Per-project overrides: create without project_id returns 400" "400" "$noproj_code"

    local created_ids=()
    local id

    # ------------------------------------------------------------------
    # 1. PyPI ALLOW in A (typosquat name 'requestes').
    # ------------------------------------------------------------------
    local pypi_typo_url="${E2E_PYPI_URL}/packages/requestes/requestes-1.0.0.tar.gz"
    id=$(_ppo_create_override "$pid_a" pypi requestes allow)
    if [ -n "$id" ]; then
        created_ids+=("$id")
        local pb_code
        pb_code=$(_ppo_gate_outcome "$label_b" GET "$pypi_typo_url")
        if [ "$pb_code" != "gate_403" ]; then
            log_skip "PyPI allow: typosquat pre-scan did not block B (${pb_code}); scanner off?"
        else
            log_pass "PyPI allow: B is blocked by the gate"
            _ppo_assert_passed "PyPI allow: A passes the gate" "$(_ppo_gate_outcome "$label_a" GET "$pypi_typo_url")"
            assert_eq "PyPI allow: B still blocked after A's request" "gate_403" "$(_ppo_gate_outcome "$label_b" GET "$pypi_typo_url")"
            _ppo_assert_passed "PyPI allow: A keeps access after B was blocked" "$(_ppo_gate_outcome "$label_a" GET "$pypi_typo_url")"
        fi
    else
        log_fail "PyPI allow: override create failed"
    fi

    # ------------------------------------------------------------------
    # 2. PyPI DENY in A on a clean package ('six'). This runs the scan
    #    pipeline and the cache-hit path with a shared CLEAN status.
    # ------------------------------------------------------------------
    local six_page six_path
    six_page=$(curl -sf -u "${label_b}:${SGW_PROXY_TOKEN}" "${E2E_PYPI_URL}/simple/six/" 2>/dev/null || true)
    six_path=$(printf '%s' "$six_page" | grep -o '/packages/[^"#]*six-1\.16\.0-py2\.py3-none-any\.whl' | head -n1)
    if [ -z "$six_path" ]; then
        log_skip "PyPI deny: six-1.16.0 wheel not on the simple page"
    else
        local six_url="${E2E_PYPI_URL}${six_path}"
        id=$(_ppo_create_override "$pid_a" pypi six deny)
        if [ -n "$id" ]; then
            created_ids+=("$id")
            assert_eq "PyPI deny: A is blocked" "403" "$(_ppo_status "$label_a" GET "$six_url")"
            assert_eq "PyPI deny: B is served" "200" "$(_ppo_status "$label_b" GET "$six_url")"
            assert_eq "PyPI deny: A still blocked after B cached the wheel" "403" "$(_ppo_status "$label_a" GET "$six_url")"
            assert_eq "PyPI deny: B still served after A was blocked" "200" "$(_ppo_status "$label_b" GET "$six_url")"
        else
            log_fail "PyPI deny: override create failed"
        fi
    fi

    # ------------------------------------------------------------------
    # 3. Docker ALLOW in A (typosquat name 'library/nginxx').
    # ------------------------------------------------------------------
    local nginxx_url="${E2E_DOCKER_URL}/v2/library/nginxx/manifests/latest"
    id=$(_ppo_create_override "$pid_a" docker docker_io_library_nginxx allow)
    if [ -n "$id" ]; then
        created_ids+=("$id")
        local db_code
        db_code=$(_ppo_gate_outcome "$label_b" GET "$nginxx_url")
        if [ "$db_code" != "gate_403" ]; then
            log_skip "Docker allow: typosquat pre-scan did not block B (${db_code}); scanner off?"
        else
            log_pass "Docker allow: B is blocked by the gate"
            _ppo_assert_passed "Docker allow: A passes the gate" "$(_ppo_gate_outcome "$label_a" GET "$nginxx_url")"
            assert_eq "Docker allow: B still blocked after A's request" "gate_403" "$(_ppo_gate_outcome "$label_b" GET "$nginxx_url")"
            _ppo_assert_passed "Docker allow: A keeps access after B was blocked (#383)" "$(_ppo_gate_outcome "$label_a" GET "$nginxx_url")"
        fi
    else
        log_fail "Docker allow: override create failed"
    fi

    # ------------------------------------------------------------------
    # 4. Docker DENY in A on a clean image. B's pull runs the full scan
    #    pipeline and caches the manifest; A must stay blocked on HEAD + GET.
    # ------------------------------------------------------------------
    local accept="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"
    local alpine_url="${E2E_DOCKER_URL}/v2/ghcr.io/jitesoft/alpine/manifests/latest"
    id=$(_ppo_create_override "$pid_a" docker ghcr_io_jitesoft_alpine deny)
    if [ -n "$id" ]; then
        created_ids+=("$id")
        assert_eq "Docker deny: A is blocked" "403" "$(_ppo_status "$label_a" GET "$alpine_url" -H "Accept: ${accept}")"
        local b_code
        b_code=$(_ppo_status "$label_b" GET "$alpine_url" -H "Accept: ${accept}")
        if [ "$b_code" = "200" ]; then
            log_pass "Docker deny: B is served (HTTP 200)"
            assert_eq "Docker deny: A's HEAD blocked after B cached the image" "403" \
                "$(_ppo_status "$label_a" HEAD "$alpine_url" -I -H "Accept: ${accept}")"
            assert_eq "Docker deny: A's GET blocked after B cached the image" "403" \
                "$(_ppo_status "$label_a" GET "$alpine_url" -H "Accept: ${accept}")"
            assert_eq "Docker deny: B's HEAD still served" "200" \
                "$(_ppo_status "$label_b" HEAD "$alpine_url" -I -H "Accept: ${accept}")"
        else
            log_skip "Docker deny: B pull returned HTTP ${b_code} (upstream or scanner unavailable?)"
        fi
    else
        log_fail "Docker deny: override create failed"
    fi

    # Every row the test created belongs to project A — no global rows.
    local global_rows
    global_rows=$(api_jq "/api/v1/overrides?active=true&per_page=200" \
        '[.data[] | select(.project_id == null and (.name == "requestes" or .name == "six" or .name == "docker_io_library_nginxx" or .name == "ghcr_io_jitesoft_alpine"))] | length' 2>/dev/null || echo "?")
    assert_eq "Per-project overrides: no global override rows were created" "0" "$global_rows"

    # Project Overrides tab data (#387, #392): A lists its own rows with a
    # components array; B lists none of them.
    if [ "${#created_ids[@]}" -gt 0 ]; then
        local ids_json first_id
        ids_json=$(printf '%s\n' "${created_ids[@]}" | jq -sc 'map(tonumber)')
        first_id="${created_ids[0]}"
        assert_eq "Exceptions: project A lists every override it owns" "${#created_ids[@]}" \
            "$(api_jq "/api/v1/projects/${pid_a}/exceptions" \
                "[.overrides[] | select(.id as \$i | ${ids_json} | index(\$i))] | length" 2>/dev/null || echo "?")"
        assert_eq "Exceptions: every override carries a components array" "true" \
            "$(api_jq "/api/v1/projects/${pid_a}/exceptions" \
                '[.overrides[] | (.components | type) == "array"] | all' 2>/dev/null || echo "?")"
        assert_eq "Exceptions: cve_ignores is an array" "array" \
            "$(api_jq "/api/v1/projects/${pid_a}/exceptions" '.cve_ignores | type' 2>/dev/null || echo "?")"
        assert_eq "Exceptions: project B does not see A's overrides" "0" \
            "$(api_jq "/api/v1/projects/${pid_b}/exceptions" \
                "[.overrides[] | select(.id as \$i | ${ids_json} | index(\$i))] | length" 2>/dev/null || echo "?")"

        # Revoke one row through the project endpoint: it leaves the tab.
        admin_curl -sf -X POST "${E2E_ADMIN_URL}/api/v1/projects/${pid_a}/overrides/${first_id}/revoke" \
            -H "Content-Type: application/json" -d '{"reason":"e2e revoke from tab"}' >/dev/null 2>&1 || true
        assert_eq "Exceptions: a revoked override leaves project A's list" "0" \
            "$(api_jq "/api/v1/projects/${pid_a}/exceptions" \
                "[.overrides[] | select(.id == ${first_id})] | length" 2>/dev/null || echo "?")"
    fi

    # Cleanup: revoke what this test created.
    for id in "${created_ids[@]}"; do
        admin_curl -sf -X DELETE "${E2E_ADMIN_URL}/api/v1/overrides/${id}" >/dev/null 2>&1 || true
    done
}
