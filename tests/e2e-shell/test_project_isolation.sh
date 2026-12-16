#!/usr/bin/env bash
# test_project_isolation.sh — projects must not influence each other (ADR-023,
# epic #382). Every suite uses fresh project labels, so earlier suites and
# earlier runs cannot leak into the assertions.
#
#   test_project_isolation_matrix    typosquat lever, all 7 ecosystems (+ a
#                                    mixed-case NuGet id): ALLOW in A passes A
#                                    only; B stays blocked; DENY-beats-ALLOW,
#                                    expiry, revoke; audit rows per project.
#   test_project_isolation_no_project pass 1 (no proxy auth): a request without
#                                    a project ignores every project's override.
#   test_project_isolation_seeded    cached artifact with a soft scanner verdict
#                                    (seeded in the DB): the real #383 cache-hit
#                                    path for 6 package ecosystems; DENY in A
#                                    blocks A only; a manual rescan keeps A's
#                                    ALLOW; hard quarantine blocks A despite it.
#   test_project_isolation_docker    #383 acceptance with real image pulls: A
#                                    keeps HEAD/GET/blob access after B's block,
#                                    with curl and crane per label; B-only
#                                    project license policy; hard quarantine.
#   test_project_isolation_license   license scenario L (npm, PyPI): global
#                                    block + ALLOW in A; B-only strict project
#                                    license policy on fresh fetch + cache hit.
#   test_project_isolation_api       override API contract: project required,
#                                    project filter, release scoping, audit.
#
# "A passes" means the gate let the request through (see e2e_gate_outcome in
# helpers.sh): typosquat names do not exist upstream, so A usually ends with an
# upstream 404. A gate 403/410 fails the assertion.
#
# Sourced by run_all.sh; do NOT set -e here.

# Typosquat lever: key|url|synthetic artifact id. The pre-scan runs before the
# upstream fetch and consults the request project's overrides. NuGet ids are
# case-insensitive: POST /overrides stores the lower-cased name and the
# override lookup lower-cases the requested id, so the mixed-case
# 'Newtonsoft.Jsin' request (synthetic row keeps the id as typed) must match
# an override created from that row.
_iso_typo_cases() {
    cat <<EOF
pypi|${E2E_PYPI_URL}/packages/requestes/requestes-1.0.0.tar.gz|pypi:requestes:*
npm|${E2E_NPM_URL}/lodsah|npm:lodsah:*
nuget|${E2E_NUGET_URL}/v3/registration/newtonsoft.jsom/index.json|nuget:newtonsoft.jsom:*
nuget-mixed|${E2E_NUGET_URL}/v3/registration/Newtonsoft.Jsin/index.json|nuget:Newtonsoft.Jsin:*
maven|${E2E_MAVEN_URL}/com/google/guava/guave/32.0.1-jre/guave-32.0.1-jre.jar|maven:com.google.guava:guave:*
rubygems|${E2E_RUBYGEMS_URL}/gems/railz-7.1.3.gem|rubygems:railz:*
gomod|${E2E_GOMOD_URL}/github.com/spf13/vipper/@v/v1.0.0.info|go:github.com/spf13/vipper:*
docker|${E2E_DOCKER_URL}/v2/library/busyboxx/manifests/latest|docker:docker_io_library_busyboxx:*
EOF
}

_iso_need_auth() {
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" != "true" ] || [ -z "${SGW_PROXY_TOKEN:-}" ]; then
        log_skip "$1: needs proxy auth (the project comes from the Basic-auth user)"
        return 1
    fi
    return 0
}

# _iso_projects prefix → "label_a pid_a label_b pid_b" (fresh labels).
_iso_projects() {
    local la lb pa pb
    la=$(e2e_unique_label "$1-a")
    lb=$(e2e_unique_label "$1-b")
    pa=$(e2e_project_id "$la")
    pb=$(e2e_project_id "$lb")
    if [ -z "$pa" ] || [ -z "$pb" ]; then
        return 1
    fi
    echo "$la $pa $lb $pb"
}

# _iso_status artifact_id → "STATUS|reason"
_iso_status() {
    e2e_artifact_field "$1" '"\(.status.status)|\(.status.quarantine_reason // "")"'
}

# _iso_db_artifact_id ecosystem name_sql_like version → newest artifact id
_iso_db_artifact_id() {
    db_exec "SELECT id FROM artifacts WHERE ecosystem='$1' AND LOWER(name) LIKE LOWER('$2') AND version='$3' ORDER BY cached_at DESC LIMIT 1" || true
}

# _iso_seed_soft artifact_id — make the shared verdict a soft scanner
# quarantine. Returns non-zero when the DB update fails.
_iso_seed_soft() {
    local esc="${1//\'/\'\'}"
    db_exec "UPDATE artifact_status SET status='QUARANTINED', quarantine_reason='soft quarantine: e2e seeded scanner verdict', quarantined_at=NOW(), released_at=NULL WHERE artifact_id='${esc}'" >/dev/null
}

# _iso_reset_clean artifact_id — put a seeded shared verdict back to CLEAN so
# an aborted case does not leave a quarantine behind for later suites.
_iso_reset_clean() {
    local esc="${1//\'/\'\'}"
    db_exec "UPDATE artifact_status SET status='CLEAN', quarantine_reason='', quarantined_at=NULL WHERE artifact_id='${esc}'" >/dev/null \
        || log_fail "cannot reset the shared status of ${1} to CLEAN"
}

# _iso_http label url → HTTP status of a GET as that project.
_iso_http() {
    curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${1}:${SGW_PROXY_TOKEN}" "$2" || true
}

# _iso_pypi_file_url package filename → absolute gate URL, empty if not listed.
_iso_pypi_file_url() {
    local page path
    page=$(curl -sf "${E2E_CURL_AUTH[@]}" "${E2E_PYPI_URL}/simple/$1/" 2>/dev/null || true)
    path=$(printf '%s' "$page" | grep -o "/packages/[^\"#]*/$2" | head -n1 || true)
    if [ -n "$path" ]; then
        echo "${E2E_PYPI_URL}${path}"
    fi
}

# ---------------------------------------------------------------------------
# G1 — isolation matrix across all ecosystems (typosquat lever)
# ---------------------------------------------------------------------------
test_project_isolation_matrix() {
    log_section "Project isolation: typosquat matrix, all ecosystems (ADR-023)"
    _iso_need_auth "Isolation matrix" || return 0

    local la pa lb pb
    read -r la pa lb pb <<<"$(_iso_projects iso-mx)" || true
    if [ -z "$pb" ]; then
        log_fail "Isolation matrix: cannot create projects A/B"
        return
    fi
    log_info "Isolation matrix: A=${la} (${pa}) B=${lb} (${pb})"

    local -a keys=() urls=() aids=() allow_ids=()
    local key url aid out name eco oid
    while IFS='|' read -r key url aid; do
        [ -z "$key" ] && continue
        # Baseline: B has no override → the pre-scan blocks it.
        # The typosquat scanner is on in config.e2e.yaml and the pre-scan
        # needs no upstream, so anything but a block is a defect.
        out=$(e2e_gate_outcome "$lb" GET "$url")
        if [ "$out" != "gate_block" ]; then
            log_fail "Isolation ${key}: typosquat pre-scan did not block B (${out})"
            continue
        fi
        log_pass "Isolation ${key}: B (no override) is blocked by the gate"
        name=$(e2e_artifact_field "$aid" '.name // empty')
        eco=$(e2e_artifact_field "$aid" '.ecosystem // empty')
        if [ -z "$name" ] || [ -z "$eco" ]; then
            log_fail "Isolation ${key}: synthetic row ${aid} not found"
            continue
        fi
        oid=$(e2e_create_override "$pa" "$eco" "$name" allow)
        if [ -z "$oid" ]; then
            log_fail "Isolation ${key}: ALLOW override create for A failed"
            continue
        fi
        e2e_assert_passed "Isolation ${key}: A with ALLOW passes the gate" "$(e2e_gate_outcome "$la" GET "$url")"
        e2e_assert_blocked "Isolation ${key}: B still blocked after A was served" "$(e2e_gate_outcome "$lb" GET "$url")"
        e2e_assert_passed "Isolation ${key}: A keeps access after B was blocked" "$(e2e_gate_outcome "$la" GET "$url")"
        local st
        st=$(_iso_status "$aid")
        case "$st" in
            "QUARANTINED|soft quarantine: typosquat"*) log_pass "Isolation ${key}: shared status stays a soft typosquat quarantine" ;;
            *) log_fail "Isolation ${key}: shared status changed: '${st}'" ;;
        esac
        local b_rows
        b_rows=$(api_get "/api/v1/overrides?project_id=${pb}&per_page=200" 2>/dev/null \
            | jq --arg n "$name" '[.data[] | select((.name | ascii_downcase) == ($n | ascii_downcase))] | length' || true)
        assert_eq "Isolation ${key}: A's override does not appear in B's override list" "0" "$b_rows"
        if [ "$eco" = "nuget" ]; then
            assert_eq "Isolation ${key}: NuGet override name is stored lower-cased" \
                "$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')" \
                "$(api_get "/api/v1/overrides?project_id=${pa}&per_page=200" 2>/dev/null \
                    | jq -r --argjson id "$oid" '[.data[] | select(.id == $id)][0].name // empty' || true)"
        fi

        # Audit: A's pass is logged for A; B has no pass row and A, holding an
        # ALLOW since its first request, has no block row.
        assert_gte "Isolation ${key}: override-served audit row carries A's project_id" 1 "$(e2e_audit_count SERVED "$aid" "$pa")"
        assert_eq "Isolation ${key}: no SERVED audit row for B" "0" "$(e2e_audit_count_now SERVED "$aid" "$pb")"
        assert_eq "Isolation ${key}: no BLOCKED audit row for A while its ALLOW is active" "0" "$(e2e_audit_count_now BLOCKED "$aid" "$pa")"
        keys+=("$key"); urls+=("$url"); aids+=("$aid"); allow_ids+=("$oid")
    done < <(_iso_typo_cases)

    if [ "${#keys[@]}" -eq 0 ]; then
        log_fail "Isolation matrix: no ecosystem blocked the typosquat names"
        return
    fi

    # A manual rescan of a synthetic typosquat row is meaningless (nothing is
    # cached); the rescan case runs on a real cached artifact in
    # test_project_isolation_seeded.
    local i deny_id code
    for i in "${!keys[@]}"; do
        key="${keys[$i]}"; url="${urls[$i]}"; aid="${aids[$i]}"; oid="${allow_ids[$i]}"
        name=$(e2e_artifact_field "$aid" '.name // empty')
        eco=$(e2e_artifact_field "$aid" '.ecosystem // empty')

        # DENY in A beats ALLOW in A.
        deny_id=$(e2e_create_override "$pa" "$eco" "$name" deny)
        if [ -n "$deny_id" ]; then
            e2e_assert_blocked "Isolation ${key}: DENY in A beats ALLOW in A" "$(e2e_gate_outcome "$la" GET "$url")"
            code=$(e2e_revoke_override "$deny_id")
            assert_eq "Isolation ${key}: revoke DENY returns 200" "200" "$code"
            e2e_assert_passed "Isolation ${key}: A passes again after the DENY is revoked" "$(e2e_gate_outcome "$la" GET "$url")"
        else
            log_fail "Isolation ${key}: DENY override create failed"
        fi

        # An expired override does not apply (no expiry field in the API → DB).
        if db_available; then
            db_exec "UPDATE policy_overrides SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = ${oid}" >/dev/null \
                || log_fail "Isolation ${key}: cannot expire the ALLOW in the DB"
            e2e_assert_blocked "Isolation ${key}: expired ALLOW in A does not apply" "$(e2e_gate_outcome "$la" GET "$url")"
            db_exec "UPDATE policy_overrides SET expires_at = NULL WHERE id = ${oid}" >/dev/null \
                || log_fail "Isolation ${key}: cannot clear the ALLOW expiry in the DB"
            e2e_assert_passed "Isolation ${key}: A passes again once the ALLOW is not expired" "$(e2e_gate_outcome "$la" GET "$url")"
        else
            log_skip "Isolation ${key}: expiry case needs PostgreSQL (no expiry field in the API)"
        fi

        # Revoke in A → A blocked; B never changed.
        code=$(e2e_revoke_override "$oid")
        assert_eq "Isolation ${key}: revoke ALLOW returns 200" "200" "$code"
        e2e_assert_blocked "Isolation ${key}: A is blocked after its ALLOW is revoked" "$(e2e_gate_outcome "$la" GET "$url")"
        e2e_assert_blocked "Isolation ${key}: B is still blocked" "$(e2e_gate_outcome "$lb" GET "$url")"

        # Audit trail carries the requesting project.
        assert_gte "Isolation ${key}: BLOCKED audit row carries B's project_id" 1 "$(e2e_audit_count BLOCKED "$aid" "$pb")"
    done
}

# ---------------------------------------------------------------------------
# No project on the request (pass 1: proxy auth off)
# ---------------------------------------------------------------------------
test_project_isolation_no_project() {
    log_section "Project isolation: request without a project ignores overrides"
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" = "true" ]; then
        log_skip "No-project isolation: proxy auth is on, every request has a project (pass 1 covers this)"
        return
    fi
    local pid_default pid_other
    pid_default=$(e2e_project_id "default")
    pid_other=$(e2e_project_id "$(e2e_unique_label iso-np)")
    if [ -z "$pid_default" ] || [ -z "$pid_other" ]; then
        log_fail "No-project isolation: cannot resolve projects"
        return
    fi

    local key url aid out name eco id
    local -a ids=()
    while IFS='|' read -r key url aid; do
        [ -z "$key" ] && continue
        out=$(e2e_gate_outcome "" GET "$url")
        if [ "$out" != "gate_block" ]; then
            log_fail "No-project ${key}: typosquat pre-scan did not block (${out})"
            continue
        fi
        name=$(e2e_artifact_field "$aid" '.name // empty')
        eco=$(e2e_artifact_field "$aid" '.ecosystem // empty')
        if [ -z "$name" ]; then
            log_fail "No-project ${key}: synthetic row ${aid} not found"
            continue
        fi
        local id_def id_oth
        id_def=$(e2e_create_override "$pid_default" "$eco" "$name" allow)
        id_oth=$(e2e_create_override "$pid_other" "$eco" "$name" allow)
        if [ -n "$id_def" ]; then ids+=("$id_def"); fi
        if [ -n "$id_oth" ]; then ids+=("$id_oth"); fi
        if [ -z "$id_def" ] || [ -z "$id_oth" ]; then
            log_fail "No-project ${key}: ALLOW override create failed (default='${id_def}' other='${id_oth}')"
            continue
        fi
        e2e_assert_blocked "No-project ${key}: ALLOW in 'default' and another project does not unblock a request without a project" \
            "$(e2e_gate_outcome "" GET "$url")"
    done < <(_iso_typo_cases)

    for id in "${ids[@]}"; do e2e_revoke_override "$id" >/dev/null; done
}

# ---------------------------------------------------------------------------
# Scenario Q — cached artifact with a soft scanner verdict (#383 cache-hit path)
# ---------------------------------------------------------------------------
# key|fetch-url|ecosystem|name LIKE|version
_iso_seeded_cases() {
    local whl
    whl=$(_iso_pypi_file_url packaging packaging-24.2-py3-none-any.whl)
    cat <<EOF
pypi|${whl}|pypi|packaging|24.2
npm|${E2E_NPM_URL}/is-number/-/is-number-7.0.0.tgz|npm|is-number|7.0.0
nuget|${E2E_NUGET_URL}/v3-flatcontainer/dapper/2.1.35/dapper.2.1.35.nupkg|nuget|dapper|2.1.35
maven|${E2E_MAVEN_URL}/org/slf4j/slf4j-api/2.0.13/slf4j-api-2.0.13.jar|maven|%slf4j-api|2.0.13
rubygems|${E2E_RUBYGEMS_URL}/gems/rake-13.2.1.gem|rubygems|rake|13.2.1
gomod|${E2E_GOMOD_URL}/github.com/google/uuid/@v/v1.6.0.zip|go|github.com/google/uuid|v1.6.0
EOF
}

test_project_isolation_seeded() {
    log_section "Project isolation: cached artifact under a soft verdict (#383 cache-hit path)"
    _iso_need_auth "Seeded quarantine" || return 0
    if ! db_available; then
        log_skip "Seeded quarantine: needs PostgreSQL to seed the shared verdict"
        return
    fi

    local la pa lb pb
    read -r la pa lb pb <<<"$(_iso_projects iso-q)" || true
    if [ -z "$pb" ]; then
        log_fail "Seeded quarantine: cannot create projects A/B"
        return
    fi
    log_info "Seeded quarantine: A=${la} (${pa}) B=${lb} (${pb})"

    local key url eco like ver aid name oid st body code
    while IFS='|' read -r key url eco like ver; do
        [ -z "$key" ] && continue
        if [ -z "$url" ]; then
            log_skip "Seeded ${key}: artifact URL not resolvable upstream"
            continue
        fi
        if [ "$key" = "maven" ] && [ -n "${SGW_CACHE_BACKEND:-}" ] && [ "${SGW_CACHE_BACKEND}" != "local" ]; then
            # Known pre-existing defect: the object-store caches (S3, Azure
            # Blob) store a Maven artifact under its name but split the id
            # maven:group:artifact:version as eco:name:version:filename on
            # Get, so a Maven artifact never hits the cache and every request
            # re-scans (parseArtifactID in internal/cache/{s3,azureblob}).
            log_skip "Seeded maven: ${SGW_CACHE_BACKEND} cache never hits Maven ids (known defect), no cache-hit path to test"
            continue
        fi
        # 1. A fetches the clean artifact: fresh scan, cached, shared CLEAN.
        code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url") || true
        if [ "$code" != "200" ]; then
            log_skip "Seeded ${key}: first fetch returned HTTP ${code} (upstream or scanner unavailable)"
            continue
        fi
        aid=$(_iso_db_artifact_id "$eco" "$like" "$ver")
        if [ -z "$aid" ]; then
            log_fail "Seeded ${key}: no artifacts row for ${eco}/${like}/${ver}"
            continue
        fi
        st=$(_iso_status "$aid")
        if [ "${st%%|*}" != "CLEAN" ]; then
            log_fail "Seeded ${key}: shared status after the first fetch is '${st}', not CLEAN"
            continue
        fi
        log_pass "Seeded ${key}: ${aid} cached with shared status CLEAN"
        name=$(e2e_artifact_field "$aid" '.name // empty')

        # 1b. DENY in A on the clean cached artifact blocks A only.
        local deny_id
        deny_id=$(e2e_create_override "$pa" "$eco" "$name" deny)
        if [ -n "$deny_id" ]; then
            e2e_assert_blocked "Seeded ${key}: DENY in A blocks A on the cache hit" "$(e2e_gate_outcome "$la" GET "$url")"
            assert_eq "Seeded ${key}: B is served while A holds a DENY" "200" "$(_iso_http "$lb" "$url")"
            e2e_assert_blocked "Seeded ${key}: A is still blocked after B was served" "$(e2e_gate_outcome "$la" GET "$url")"
            assert_eq "Seeded ${key}: shared status stays CLEAN under A's DENY" "CLEAN" "$(_iso_status "$aid" | cut -d'|' -f1)"
            assert_eq "Seeded ${key}: revoke DENY returns 200" "200" "$(e2e_revoke_override "$deny_id")"
            assert_eq "Seeded ${key}: A is served again after the DENY is revoked" "200" "$(_iso_http "$la" "$url")"
        else
            log_fail "Seeded ${key}: DENY override create failed"
        fi

        # 2. The shared verdict becomes a soft scanner quarantine.
        if ! _iso_seed_soft "$aid"; then
            log_fail "Seeded ${key}: cannot seed the soft verdict"
            continue
        fi
        e2e_assert_blocked "Seeded ${key}: B (no override) is blocked on the cache hit" "$(e2e_gate_outcome "$lb" GET "$url")"
        e2e_assert_blocked "Seeded ${key}: A without an override is blocked too" "$(e2e_gate_outcome "$la" GET "$url")"

        # 3. ALLOW in A: A is served from the cache, B stays blocked.
        oid=$(e2e_create_override "$pa" "$eco" "$name" allow)
        if [ -z "$oid" ]; then
            log_fail "Seeded ${key}: ALLOW override create failed"
            _iso_reset_clean "$aid"
            continue
        fi
        assert_eq "Seeded ${key}: A with ALLOW is served (HTTP 200)" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url")"
        e2e_assert_blocked "Seeded ${key}: B is blocked after A was served" "$(e2e_gate_outcome "$lb" GET "$url")"
        assert_eq "Seeded ${key}: A is still served after B's block (#383)" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url")"
        st=$(_iso_status "$aid")
        assert_eq "Seeded ${key}: shared status keeps the soft verdict" \
            "QUARANTINED|soft quarantine: e2e seeded scanner verdict" "$st"
        assert_gte "Seeded ${key}: SERVED_UNDER_OVERRIDE audit row with A's project_id" 1 \
            "$(e2e_audit_count SERVED_UNDER_OVERRIDE "$aid" "$pa")"
        assert_eq "Seeded ${key}: no SERVED_UNDER_OVERRIDE row for B" "0" \
            "$(e2e_audit_count_now SERVED_UNDER_OVERRIDE "$aid" "$pb")"

        # 3b. A manual rescan runs without a project: it recomputes only the
        #     shared verdict (the scanners find the artifact clean, so the
        #     seeded soft verdict goes back to CLEAN) and leaves A's ALLOW
        #     alone. Re-seeding the soft verdict then must again serve A and
        #     block B without any new override.
        code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/rescan")
        assert_eq "Seeded ${key}: rescan of the soft quarantine returns 202" "202" "$code"
        st=$(_iso_wait_not_status "$aid" PENDING_SCAN 180)
        assert_eq "Seeded ${key}: the rescan writes the base verdict CLEAN" "CLEAN" "${st%%|*}"
        assert_eq "Seeded ${key}: A's ALLOW is still active after the rescan" "false" \
            "$(api_get "/api/v1/overrides?project_id=${pa}&per_page=200" 2>/dev/null \
                | jq -r --argjson id "$oid" '[.data[] | select(.id == $id)][0] | if . == null then "missing" else (.revoked | tostring) end' || true)"
        assert_eq "Seeded ${key}: the rescan created no override for B" "0" \
            "$(api_get "/api/v1/overrides?project_id=${pb}&per_page=200" 2>/dev/null \
                | jq --arg n "$name" '[.data[] | select((.name | ascii_downcase) == ($n | ascii_downcase))] | length' || true)"
        if _iso_seed_soft "$aid"; then
            assert_eq "Seeded ${key}: after the rescan A is served under its ALLOW" "200" "$(_iso_http "$la" "$url")"
            e2e_assert_blocked "Seeded ${key}: after the rescan B is still blocked" "$(e2e_gate_outcome "$lb" GET "$url")"
        else
            log_fail "Seeded ${key}: cannot re-seed the soft verdict after the rescan"
        fi

        # 4. Hard quarantine blocks A despite its ALLOW and cannot be released.
        code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/quarantine")
        assert_eq "Seeded ${key}: manual (hard) quarantine returns 200" "200" "$code"
        e2e_assert_blocked "Seeded ${key}: hard quarantine blocks A despite its ALLOW" "$(e2e_gate_outcome "$la" GET "$url")"
        body=$(mktemp)
        code=$(admin_curl -s -o "$body" -w "%{http_code}" -X POST \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/release" \
            -H "Content-Type: application/json" -d "{\"project_id\":${pa}}")
        assert_eq "Seeded ${key}: release of a hard quarantine returns 409" "409" "$code"
        assert_eq "Seeded ${key}: 409 body names hard_quarantine" "hard_quarantine" "$(jq -r '.error // empty' <"$body")"
        rm -f "$body"
        code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/rescan")
        assert_eq "Seeded ${key}: rescan of a hard quarantine returns 409" "409" "$code"

        # 5. Delete lifts the hard quarantine: the next fetch scans again.
        e2e_revoke_override "$oid" >/dev/null
        code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X DELETE \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")")
        assert_eq "Seeded ${key}: delete of the hard-quarantined artifact returns 200" "200" "$code"
        assert_eq "Seeded ${key}: B is served after delete + fresh scan" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${lb}:${SGW_PROXY_TOKEN}" "$url")"
    done < <(_iso_seeded_cases)
}

# ---------------------------------------------------------------------------
# Docker A/B with real pulls (#383 acceptance)
# ---------------------------------------------------------------------------
_ISO_DOCKER_ACCEPT="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json"

# _iso_crane label verb ref → exit status of crane with a per-label DOCKER_CONFIG.
_iso_crane() {
    local label="$1" verb="$2" ref="$3" cfg rc
    cfg=$(mktemp -d)
    DOCKER_CONFIG="$cfg" crane auth login "$E2E_DOCKER_REGISTRY_HOST" \
        -u "$label" -p "$SGW_PROXY_TOKEN" >/dev/null 2>&1
    DOCKER_CONFIG="$cfg" timeout 300 crane "$verb" --insecure "$ref" >/dev/null 2>&1
    rc=$?
    rm -rf "$cfg"
    return $rc
}

test_project_isolation_docker() {
    log_section "Project isolation: Docker A/B with real pulls (#383)"
    _iso_need_auth "Docker A/B" || return 0
    if ! db_available; then
        log_skip "Docker A/B: needs PostgreSQL to seed the shared verdict"
        return
    fi

    local la pa lb pb
    read -r la pa lb pb <<<"$(_iso_projects iso-dk)" || true
    if [ -z "$pb" ]; then
        log_fail "Docker A/B: cannot create projects A/B"
        return
    fi
    log_info "Docker A/B: A=${la} (${pa}) B=${lb} (${pb})"

    local image="gcr.io/distroless/static" tag="nonroot"
    local murl="${E2E_DOCKER_URL}/v2/${image}/manifests/${tag}"
    local ref="${E2E_DOCKER_REGISTRY_HOST}/${image}:${tag}"
    local hdr=(-H "Accept: ${_ISO_DOCKER_ACCEPT}")
    local mf code
    mf=$(mktemp)

    # 1. A pulls the clean image: fresh scan, cached.
    code=$(curl -s -o "$mf" -w "%{http_code}" --max-time 600 -u "${la}:${SGW_PROXY_TOKEN}" "${hdr[@]}" "$murl") || true
    if [ "$code" != "200" ]; then
        log_skip "Docker A/B: first pull returned HTTP ${code} (upstream or scanner unavailable)"
        rm -f "$mf"
        return
    fi
    local aid
    aid=$(db_exec "SELECT id FROM artifacts WHERE ecosystem='docker' AND id LIKE 'docker:%distroless_static:${tag}' ORDER BY cached_at DESC LIMIT 1" || true)
    if [ -z "$aid" ]; then
        log_fail "Docker A/B: no artifacts row for ${image}:${tag}"
        rm -f "$mf"
        return
    fi
    log_pass "Docker A/B: ${aid} pulled and cached by A"

    # Resolve one blob: index → linux/amd64 manifest → config blob.
    local blob_url="" pdigest cdigest
    pdigest=$(jq -r '[.manifests[]? | select(.platform.os == "linux" and .platform.architecture == "amd64")][0].digest // empty' <"$mf" 2>/dev/null || true)
    if [ -n "$pdigest" ]; then
        curl -s -o "$mf" --max-time 600 -u "${la}:${SGW_PROXY_TOKEN}" "${hdr[@]}" \
            "${E2E_DOCKER_URL}/v2/${image}/manifests/${pdigest}" || true
    fi
    cdigest=$(jq -r '.config.digest // empty' <"$mf" 2>/dev/null || true)
    if [ -n "$cdigest" ]; then blob_url="${E2E_DOCKER_URL}/v2/${image}/blobs/${cdigest}"; fi
    rm -f "$mf"

    _iso_docker_a_ok() {
        # _iso_docker_a_ok context — A's HEAD, GET, blob and crane pass.
        assert_eq "Docker A/B: $1: A manifest HEAD 200" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" -I --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "${hdr[@]}" "$murl")"
        assert_eq "Docker A/B: $1: A manifest GET 200" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "${hdr[@]}" "$murl")"
        if [ -n "$blob_url" ]; then
            assert_eq "Docker A/B: $1: A config blob GET 200" "200" \
                "$(curl -s -L -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$blob_url")"
        fi
        if _iso_crane "$la" digest "$ref"; then log_pass "Docker A/B: $1: crane digest (HEAD) as A succeeds"; else log_fail "Docker A/B: $1: crane digest (HEAD) as A failed"; fi
        if _iso_crane "$la" manifest "$ref"; then log_pass "Docker A/B: $1: crane manifest (GET) as A succeeds"; else log_fail "Docker A/B: $1: crane manifest (GET) as A failed"; fi
    }

    # 2. Soft scanner verdict on the shared status.
    if ! _iso_seed_soft "$aid"; then
        log_fail "Docker A/B: cannot seed the soft verdict"
        return
    fi
    e2e_assert_blocked "Docker A/B: soft verdict: A without override is blocked on HEAD" \
        "$(e2e_gate_outcome "$la" HEAD "$murl" "${hdr[@]}")"

    local name oid
    name=$(e2e_artifact_field "$aid" '.name // empty')
    oid=$(e2e_create_override "$pa" docker "$name" allow)
    if [ -z "$oid" ]; then
        log_fail "Docker A/B: ALLOW override create failed (name='${name}')"
        _iso_reset_clean "$aid"
        return
    fi
    _iso_docker_a_ok "soft verdict, before B"
    e2e_assert_blocked "Docker A/B: soft verdict: B HEAD blocked" "$(e2e_gate_outcome "$lb" HEAD "$murl" "${hdr[@]}")"
    e2e_assert_blocked "Docker A/B: soft verdict: B GET blocked" "$(e2e_gate_outcome "$lb" GET "$murl" "${hdr[@]}")"
    if _iso_crane "$lb" manifest "$ref"; then log_fail "Docker A/B: soft verdict: crane manifest as B succeeded"; else log_pass "Docker A/B: soft verdict: crane manifest as B fails"; fi
    _iso_docker_a_ok "soft verdict, after B's block (#383)"
    assert_eq "Docker A/B: shared status keeps the soft verdict" \
        "QUARANTINED|soft quarantine: e2e seeded scanner verdict" "$(_iso_status "$aid")"
    assert_gte "Docker A/B: SERVED_UNDER_OVERRIDE audit row with A's project_id" 1 \
        "$(e2e_audit_count SERVED_UNDER_OVERRIDE "$aid" "$pa")"

    # 3. B-only project license policy (strict projects): the #383 regression
    #    path for project license policies. Shared status is CLEAN again.
    _iso_reset_clean "$aid"
    e2e_revoke_override "$oid" >/dev/null
    local lic
    lic=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/licenses" 2>/dev/null | jq -r '.licenses[0] // empty' || true)
    if [ "${SGW_PROJECTS_MODE:-lazy}" != "strict" ]; then
        log_skip "Docker A/B: project license policy needs strict projects mode"
    elif [ -z "$lic" ]; then
        log_skip "Docker A/B: the image SBOM lists no license; project license case skipped"
    else
        local put
        put=$(admin_curl -s -o /dev/null -w "%{http_code}" -X PUT \
            "${E2E_ADMIN_URL}/api/v1/projects/${pb}/license-policy" -H "Content-Type: application/json" \
            -d "$(jq -n --arg l "$lic" '{mode:"override", blocked:[$l], warned:[], allowed:[], unknown_action:"allow"}')")
        assert_eq "Docker A/B: B-only license policy blocking '${lic}' saved" "200" "$put"
        sleep 1
        e2e_assert_blocked "Docker A/B: B's own license policy blocks B's GET" "$(e2e_gate_outcome "$lb" GET "$murl" "${hdr[@]}")"
        e2e_assert_blocked "Docker A/B: B's own license policy blocks B's HEAD (cache hit)" "$(e2e_gate_outcome "$lb" HEAD "$murl" "${hdr[@]}")"
        if _iso_crane "$lb" digest "$ref"; then log_fail "Docker A/B: crane digest (HEAD) as B succeeded under B's license policy"; else log_pass "Docker A/B: crane digest (HEAD) as B fails under B's license policy"; fi
        if _iso_crane "$lb" manifest "$ref"; then log_fail "Docker A/B: crane manifest (GET) as B succeeded under B's license policy"; else log_pass "Docker A/B: crane manifest (GET) as B fails under B's license policy"; fi
        _iso_docker_a_ok "after B's license block"
        assert_eq "Docker A/B: shared status stays CLEAN under B's license policy" "CLEAN" "$(_iso_status "$aid" | cut -d'|' -f1)"
        admin_curl -s -o /dev/null -X DELETE "${E2E_ADMIN_URL}/api/v1/projects/${pb}/license-policy"
    fi

    # 3b. DENY in A while the shared status is CLEAN: A is blocked on every
    #     path, B is served, B's fetch does not unblock A, the shared status
    #     stays CLEAN, and revoking the DENY serves A again.
    local did
    did=$(e2e_create_override "$pa" docker "$name" deny)
    if [ -z "$did" ]; then
        log_fail "Docker A/B: DENY override create failed (name='${name}')"
    else
        e2e_assert_blocked "Docker A/B: DENY in A: A HEAD blocked" "$(e2e_gate_outcome "$la" HEAD "$murl" "${hdr[@]}")"
        e2e_assert_blocked "Docker A/B: DENY in A: A GET blocked" "$(e2e_gate_outcome "$la" GET "$murl" "${hdr[@]}")"
        if _iso_crane "$la" digest "$ref"; then log_fail "Docker A/B: DENY in A: crane digest (HEAD) as A succeeded"; else log_pass "Docker A/B: DENY in A: crane digest (HEAD) as A fails"; fi
        if _iso_crane "$la" manifest "$ref"; then log_fail "Docker A/B: DENY in A: crane manifest (GET) as A succeeded"; else log_pass "Docker A/B: DENY in A: crane manifest (GET) as A fails"; fi
        assert_eq "Docker A/B: DENY in A: B manifest HEAD 200" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" -I --max-time 300 -u "${lb}:${SGW_PROXY_TOKEN}" "${hdr[@]}" "$murl")"
        assert_eq "Docker A/B: DENY in A: B manifest GET 200" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${lb}:${SGW_PROXY_TOKEN}" "${hdr[@]}" "$murl")"
        if _iso_crane "$lb" manifest "$ref"; then log_pass "Docker A/B: DENY in A: crane manifest (GET) as B succeeds"; else log_fail "Docker A/B: DENY in A: crane manifest (GET) as B failed"; fi
        e2e_assert_blocked "Docker A/B: DENY in A: A HEAD still blocked after B's fetch" "$(e2e_gate_outcome "$la" HEAD "$murl" "${hdr[@]}")"
        e2e_assert_blocked "Docker A/B: DENY in A: A GET still blocked after B's fetch" "$(e2e_gate_outcome "$la" GET "$murl" "${hdr[@]}")"
        assert_eq "Docker A/B: DENY in A: shared status stays CLEAN" "CLEAN" "$(_iso_status "$aid" | cut -d'|' -f1)"
        e2e_revoke_override "$did" >/dev/null
        assert_eq "Docker A/B: DENY revoked: A manifest GET 200" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "${hdr[@]}" "$murl")"
    fi

    # 4. Hard quarantine blocks A even with an ALLOW; release → 409.
    oid=$(e2e_create_override "$pa" docker "$name" allow)
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST \
        "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/quarantine")
    assert_eq "Docker A/B: manual (hard) quarantine returns 200" "200" "$code"
    e2e_assert_blocked "Docker A/B: hard quarantine blocks A's HEAD despite ALLOW" "$(e2e_gate_outcome "$la" HEAD "$murl" "${hdr[@]}")"
    e2e_assert_blocked "Docker A/B: hard quarantine blocks A's GET despite ALLOW" "$(e2e_gate_outcome "$la" GET "$murl" "${hdr[@]}")"
    if _iso_crane "$la" manifest "$ref"; then log_fail "Docker A/B: crane manifest as A succeeded under a hard quarantine"; else log_pass "Docker A/B: crane manifest as A fails under a hard quarantine"; fi
    local body
    body=$(mktemp)
    code=$(admin_curl -s -o "$body" -w "%{http_code}" -X POST \
        "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/release" \
        -H "Content-Type: application/json" -d "{\"project_id\":${pa}}")
    assert_eq "Docker A/B: release of a hard quarantine returns 409" "409" "$code"
    assert_eq "Docker A/B: 409 body names hard_quarantine" "hard_quarantine" "$(jq -r '.error // empty' <"$body")"
    rm -f "$body"

    if [ -n "$oid" ]; then e2e_revoke_override "$oid" >/dev/null; fi
    admin_curl -s -o /dev/null -X DELETE "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")"
}

# ---------------------------------------------------------------------------
# Scenario L — license policy isolation (npm, PyPI)
# ---------------------------------------------------------------------------
_ISO_GLOBAL_OPEN='{"enabled":true,"blocked":[],"warned":[],"allowed":[],"unknown_action":"allow","on_sbom_error":"allow","or_semantics":"any_allowed"}'

# _iso_wait_status artifact_id expected_status [seconds] → final "STATUS|reason"
_iso_wait_status() {
    local aid="$1" want="$2" max="${3:-30}" st="" i
    for ((i = 0; i < max; i += 2)); do
        st=$(_iso_status "$aid")
        [ "${st%%|*}" = "$want" ] && break
        sleep 2
    done
    echo "$st"
}

# _iso_wait_not_status artifact_id status [seconds] → "STATUS|reason" once the
# status is no longer the given one (or the last read on timeout).
_iso_wait_not_status() {
    local aid="$1" old="$2" max="${3:-30}" st="" i
    for ((i = 0; i < max; i += 2)); do
        st=$(_iso_status "$aid")
        [ -n "$st" ] && [ "${st%%|*}" != "$old" ] && break
        sleep 2
    done
    echo "$st"
}

# _iso_license_case context aid url_cached url_fresh_b url_fresh_a eco
_iso_license_case() {
    local ctx="$1" aid="$2" url="$3" url_b="$4" url_a="$5" eco="$6"
    local la pa lb pb code st lic oid
    read -r la pa lb pb <<<"$(_iso_projects "iso-l${eco}")" || true
    if [ -z "$pb" ]; then
        log_fail "${ctx}: cannot create projects A/B"
        return
    fi

    code=$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url") || true
    if [ "$code" != "200" ]; then
        log_skip "${ctx}: first fetch returned HTTP ${code}"
        return
    fi
    sleep 5  # async SBOM write
    lic=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$aid")/licenses" 2>/dev/null | jq -r '.licenses[0] // empty' || true)
    if [ -z "$lic" ]; then
        log_skip "${ctx}: no license in the SBOM of ${aid}"
        return
    fi
    log_pass "${ctx}: ${aid} cached, license '${lic}'"

    # --- Global block + ALLOW in A ---------------------------------------
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X PUT "${E2E_ADMIN_URL}/api/v1/policy/licenses" \
        -H "Content-Type: application/json" \
        -d "$(jq -n --arg l "$lic" '{enabled:true, blocked:[$l], warned:[], allowed:[], unknown_action:"allow", on_sbom_error:"allow", or_semantics:"any_allowed"}')")
    assert_eq "${ctx}: global block of '${lic}' saved" "200" "$code"
    st=$(_iso_wait_status "$aid" QUARANTINED 30)
    case "$st" in
        "QUARANTINED|soft quarantine: license policy"*) log_pass "${ctx}: re-evaluation writes a soft license quarantine" ;;
        *) log_fail "${ctx}: expected a soft license quarantine, got '${st}'" ;;
    esac
    e2e_assert_blocked "${ctx}: global block: B is blocked" "$(e2e_gate_outcome "$lb" GET "$url")"
    e2e_assert_blocked "${ctx}: global block: A without override is blocked" "$(e2e_gate_outcome "$la" GET "$url")"

    local name
    name=$(e2e_artifact_field "$aid" '.name // empty')
    oid=$(e2e_create_override "$pa" "$eco" "$name" allow)
    if [ -n "$oid" ]; then
        assert_eq "${ctx}: global block: A with ALLOW is served" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url")"
        e2e_assert_blocked "${ctx}: global block: B still blocked" "$(e2e_gate_outcome "$lb" GET "$url")"
        assert_eq "${ctx}: global block: A still served after B's block" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url")"
        st=$(_iso_status "$aid")
        case "$st" in
            "QUARANTINED|soft quarantine: license policy"*) log_pass "${ctx}: B's request leaves the shared soft quarantine as it was" ;;
            *) log_fail "${ctx}: shared status changed after A/B requests: '${st}'" ;;
        esac
        assert_gte "${ctx}: SERVED_UNDER_OVERRIDE audit row with A's project_id" 1 \
            "$(e2e_audit_count SERVED_UNDER_OVERRIDE "$aid" "$pa")"
        e2e_revoke_override "$oid" >/dev/null
        e2e_assert_blocked "${ctx}: global block: A is blocked after its ALLOW is revoked" "$(e2e_gate_outcome "$la" GET "$url")"
    else
        log_fail "${ctx}: ALLOW override create failed"
    fi

    admin_curl -s -o /dev/null -X PUT "${E2E_ADMIN_URL}/api/v1/policy/licenses" \
        -H "Content-Type: application/json" -d "$_ISO_GLOBAL_OPEN"
    admin_curl -s -o /dev/null -X DELETE "${E2E_ADMIN_URL}/api/v1/policy/licenses"
    st=$(_iso_wait_status "$aid" CLEAN 30)
    assert_eq "${ctx}: global unblock releases the shared status to CLEAN" "CLEAN" "${st%%|*}"

    # --- B-only strict project license policy ------------------------------
    if [ "${SGW_PROJECTS_MODE:-lazy}" != "strict" ]; then
        log_skip "${ctx}: project license policy needs strict projects mode"
        return
    fi
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X PUT \
        "${E2E_ADMIN_URL}/api/v1/projects/${pb}/license-policy" -H "Content-Type: application/json" \
        -d "$(jq -n --arg l "$lic" '{mode:"override", blocked:[$l], warned:[], allowed:[], unknown_action:"allow"}')")
    assert_eq "${ctx}: B-only license policy blocking '${lic}' saved" "200" "$code"
    sleep 1

    # Cache hit.
    e2e_assert_blocked "${ctx}: B's policy blocks B on the cache hit" "$(e2e_gate_outcome "$lb" GET "$url")"
    assert_eq "${ctx}: A keeps 200 on the cache hit after B's block" "200" \
        "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url")"
    assert_eq "${ctx}: shared status stays CLEAN under B's policy" "CLEAN" "$(_iso_status "$aid" | cut -d'|' -f1)"

    # Fresh fetch by B first, then A on the cache hit.
    if [ -n "$url_b" ]; then
        e2e_assert_blocked "${ctx}: B's policy blocks B's fresh fetch" "$(e2e_gate_outcome "$lb" GET "$url_b")"
        assert_eq "${ctx}: A gets the artifact B's fresh fetch blocked (HTTP 200)" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url_b")"
    else
        log_skip "${ctx}: no second version for the B-first fresh fetch"
    fi
    # Fresh fetch by A first, then B and A on the cache hit.
    if [ -n "$url_a" ]; then
        assert_eq "${ctx}: A's fresh fetch is served under B's policy (HTTP 200)" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url_a")"
        sleep 5  # async SBOM write, so the cache-hit license gate sees the license
        e2e_assert_blocked "${ctx}: B is blocked on the cache hit of A's fresh fetch" "$(e2e_gate_outcome "$lb" GET "$url_a")"
        assert_eq "${ctx}: A keeps 200 on the cache hit after B's block" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url_a")"
    else
        log_skip "${ctx}: no third version for the A-first fresh fetch"
    fi
    admin_curl -s -o /dev/null -X DELETE "${E2E_ADMIN_URL}/api/v1/projects/${pb}/license-policy"
}

test_project_isolation_license() {
    log_section "Project isolation: license policy (scenario L)"
    _iso_need_auth "License isolation" || return 0

    _iso_license_case "License npm" "npm:ms:2.1.3" \
        "${E2E_NPM_URL}/ms/-/ms-2.1.3.tgz" \
        "${E2E_NPM_URL}/ms/-/ms-2.1.2.tgz" \
        "${E2E_NPM_URL}/ms/-/ms-2.1.1.tgz" npm

    local u1 u2 u3 aid=""
    u1=$(_iso_pypi_file_url iniconfig iniconfig-2.0.0-py3-none-any.whl)
    u2=$(_iso_pypi_file_url iniconfig iniconfig-1.1.1-py2.py3-none-any.whl)
    u3=$(_iso_pypi_file_url iniconfig iniconfig-2.1.0-py3-none-any.whl)
    if [ -z "$u1" ]; then
        log_skip "License pypi: iniconfig 2.0.0 wheel not on the simple page"
        return
    fi
    # Fetch once to learn the PyPI artifact id from the API.
    curl -s -o /dev/null --max-time 300 "${E2E_CURL_AUTH[@]}" "$u1" || true
    aid=$(api_get "/api/v1/artifacts?ecosystem=pypi&name=iniconfig&per_page=50" 2>/dev/null \
        | jq -r '[.data[]? | select(.version == "2.0.0")][0].id // empty' || true)
    if [ -z "$aid" ]; then
        log_skip "License pypi: cannot resolve the iniconfig 2.0.0 artifact id"
        return
    fi
    _iso_license_case "License pypi" "$aid" "$u1" "$u2" "$u3" pypi
}

# ---------------------------------------------------------------------------
# Override API contract (#384, #386)
# ---------------------------------------------------------------------------
test_project_isolation_api() {
    log_section "Project isolation: override API contract"
    _iso_need_auth "Override API" || return 0

    local la pa lb pb code body
    read -r la pa lb pb <<<"$(_iso_projects iso-api)" || true
    if [ -z "$pb" ]; then
        log_fail "Override API: cannot create projects A/B"
        return
    fi

    # Make sure the synthetic npm typosquat row exists.
    local url="${E2E_NPM_URL}/lodsah" aid="npm:lodsah:*"
    e2e_gate_outcome "$lb" GET "$url" >/dev/null
    local aid_enc
    aid_enc=$(e2e_urlencode "$aid")

    # Project is required everywhere.
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
        -H "Content-Type: application/json" -d '{"ecosystem":"npm","name":"lodsah","scope":"package","kind":"allow"}')
    assert_eq "Override API: POST /overrides without project_id → 400" "400" "$code"
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
        -H "Content-Type: application/json" -d '{"project_id":999999,"ecosystem":"npm","name":"lodsah","scope":"package","kind":"allow"}')
    assert_eq "Override API: POST /overrides for an unknown project → 404" "404" "$code"
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
        -H "Content-Type: application/json" -d "{\"project_id\":${pa},\"ecosystem\":\"npm\",\"name\":\"lodsah\",\"scope\":\"package\",\"kind\":\"maybe\"}")
    assert_eq "Override API: POST /overrides with an invalid kind → 400" "400" "$code"
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/artifacts/${aid_enc}/release" \
        -H "Content-Type: application/json" -d '{}')
    assert_eq "Override API: release without project_id → 400" "400" "$code"
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/artifacts/${aid_enc}/override" \
        -H "Content-Type: application/json" -d '{"scope":"package","reason":"e2e"}')
    assert_eq "Override API: artifact override without project_id → 400" "400" "$code"
    code=$(admin_curl -s -o /dev/null -w "%{http_code}" "${E2E_ADMIN_URL}/api/v1/overrides?project_id=abc") || true
    assert_eq "Override API: GET /overrides?project_id=abc → 400" "400" "$code"

    # Release for A creates a row for A only and leaves the shared status.
    local before after oid
    before=$(_iso_status "$aid" | cut -d'|' -f1)
    body=$(mktemp)
    code=$(admin_curl -s -o "$body" -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/artifacts/${aid_enc}/release" \
        -H "Content-Type: application/json" -d "{\"project_id\":${pa},\"reason\":\"e2e release for A\"}")
    assert_eq "Override API: release for project A → 200" "200" "$code"
    oid=$(jq -r '.override_id // empty' <"$body")
    assert_eq "Override API: release response names project A" "$pa" "$(jq -r '.project_id // empty' <"$body")"
    rm -f "$body"
    after=$(_iso_status "$aid" | cut -d'|' -f1)
    assert_eq "Override API: release leaves the shared status unchanged" "$before" "$after"

    local rows
    rows=$(api_get "/api/v1/overrides?project_id=${pa}&per_page=200" 2>/dev/null || true)
    assert_eq "Override API: ?project_id=A returns only A's rows" "0" \
        "$(printf '%s' "$rows" | jq --argjson p "$pa" '[.data[] | select(.project_id != $p)] | length')"
    assert_eq "Override API: ?project_id=A contains the release override" "1" \
        "$(printf '%s' "$rows" | jq --argjson id "${oid:-0}" '[.data[] | select(.id == $id)] | length')"
    rows=$(api_get "/api/v1/overrides?project_id=${pb}&per_page=200" 2>/dev/null || true)
    assert_eq "Override API: ?project_id=B does not contain A's override" "0" \
        "$(printf '%s' "$rows" | jq --argjson id "${oid:-0}" '[.data[] | select(.id == $id)] | length')"
    assert_eq "Override API: /projects/B/overrides does not contain A's override" "0" \
        "$(api_get "/api/v1/projects/${pb}/overrides" 2>/dev/null | jq --argjson id "${oid:-0}" '[.items[]? | select(.id == $id)] | length')"
    assert_eq "Override API: /projects/A/overrides contains A's override" "1" \
        "$(api_get "/api/v1/projects/${pa}/overrides" 2>/dev/null | jq --argjson id "${oid:-0}" '[.items[]? | select(.id == $id)] | length')"
    assert_gte "Override API: RELEASED audit row carries A's project_id" 1 "$(e2e_audit_count RELEASED "$aid" "$pa")"

    e2e_assert_passed "Override API: A passes after its release" "$(e2e_gate_outcome "$la" GET "$url")"
    e2e_assert_blocked "Override API: B is still blocked after A's release" "$(e2e_gate_outcome "$lb" GET "$url")"

    # No endpoint writes a global row.
    if db_available; then
        assert_eq "Override API: no active global override rows exist" "0" \
            "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NULL AND revoked = FALSE")"
    fi

    if [ -n "$oid" ]; then
        e2e_revoke_override "$oid" >/dev/null
    fi
}

# ---------------------------------------------------------------------------
# Artifact ↔ component mapping across projects (#391)
# ---------------------------------------------------------------------------
# _iso_upload_sbom project_label component purl... → "component_id scan_run_id"
_iso_upload_sbom() {
    local label="$1" comp="$2" sbom resp
    shift 2
    sbom=$(printf '%s\n' "$@" | jq -R -s '{bomFormat:"CycloneDX", specVersion:"1.5", version:1,
        components:[split("\n")[] | select(length > 0)
            | capture("^pkg:npm/(?<name>[^@]+)@(?<version>.+)$") + {type:"library"}
            | . + {purl:("pkg:npm/" + .name + "@" + .version)} | {type, name, version, purl}]}')
    # The scan-upload limiter allows a burst of 10 uploads per token and then
    # one per minute; the vuln_scan_* suites share the global token, so wait
    # out a 429 instead of failing.
    local out code i
    out=$(mktemp)
    for i in 1 2 3; do
        code=$(curl -s -o "$out" -w "%{http_code}" -X POST \
            "${E2E_ADMIN_URL}/api/v1/projects/${label}/components/${comp}/scans?ecosystem=npm" \
            -H "Authorization: Bearer ${SGW_PROXY_TOKEN}" -H "Content-Type: application/vnd.cyclonedx+json" \
            --data-binary "$sbom" || true)
        [ "$code" != "429" ] && break
        sleep 65
    done
    resp=$(cat "$out")
    rm -f "$out"
    printf '%s' "$resp" | jq -r '"\(.component_id // "") \(.scan_run_id // "")"' 2>/dev/null || true
}

# _iso_has_component artifact_id component_id [project_id] → true|false
# (exact id match; with project_id also the component's project must match).
# Components come from the list endpoint only (GET /artifacts does the batch
# lookup; the detail does not).
_iso_has_component() {
    api_get "/api/v1/artifacts?ecosystem=npm&name=ms&per_page=200" 2>/dev/null \
        | jq -r --arg id "$1" --arg c "$2" --arg p "${3:-}" \
            '[.data[]? | select(.id == $id)][0] | [.components[]?
                | select((.id | tostring) == $c and ($p == "" or (.project_id | tostring) == $p))]
              | length > 0' || true
}

_iso_wait_scan_done() {
    local run="$1" st="" i
    for i in $(seq 1 30); do
        st=$(admin_curl -sf "${E2E_ADMIN_URL}/api/v1/vulnerabilities/scan-runs/${run}" | jq -r '.status // ""' || true)
        case "$st" in done|failed) break ;; esac
        sleep 1
    done
    echo "$st"
}

test_project_isolation_components() {
    log_section "Project isolation: artifact components per project (#391)"
    _iso_need_auth "Components" || return 0
    local pre
    pre=$(admin_curl -s -o /dev/null -w "%{http_code}" "${E2E_ADMIN_URL}/api/v1/vulnerabilities/summary" || true)
    if [ "$pre" = "503" ]; then
        log_skip "Components: vulnerability scan disabled"
        return
    fi

    local la pa lb pb
    read -r la pa lb pb <<<"$(_iso_projects iso-cmp)" || true
    if [ -z "$pb" ]; then
        log_fail "Components: cannot create projects A/B"
        return
    fi
    # Two cached npm artifacts (fetched as A; served CLEAN).
    local v1="2.1.3" v2="2.1.2" v
    for v in "$v1" "$v2"; do
        curl -s -o /dev/null --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "${E2E_NPM_URL}/ms/-/ms-${v}.tgz" || true
    done
    if [ -z "$(e2e_artifact_field "npm:ms:${v1}" '.id // empty')" ] || [ -z "$(e2e_artifact_field "npm:ms:${v2}" '.id // empty')" ]; then
        log_skip "Components: npm ms ${v1}/${v2} not cached"
        return
    fi

    local comp_a comp_b run_a run_b
    read -r comp_a run_a <<<"$(_iso_upload_sbom "$la" "iso-comp-a" "pkg:npm/ms@${v1}")" || true
    read -r comp_b run_b <<<"$(_iso_upload_sbom "$lb" "iso-comp-b" "pkg:npm/ms@${v2}")" || true
    if [ -z "$comp_a" ] || [ -z "$comp_b" ]; then
        log_fail "Components: SBOM upload failed (a='${comp_a}' b='${comp_b}')"
        return
    fi
    assert_eq "Components: A's SBOM scan finishes" "done" "$(_iso_wait_scan_done "$run_a")"
    assert_eq "Components: B's SBOM scan finishes" "done" "$(_iso_wait_scan_done "$run_b")"

    assert_eq "Components: ms ${v1} lists A's component with A's project" "true" \
        "$(_iso_has_component "npm:ms:${v1}" "$comp_a" "$pa")"
    assert_eq "Components: ms ${v1} does not list B's component" "false" \
        "$(_iso_has_component "npm:ms:${v1}" "$comp_b")"
    assert_eq "Components: ms ${v2} lists B's component with B's project" "true" \
        "$(_iso_has_component "npm:ms:${v2}" "$comp_b" "$pb")"
    assert_eq "Components: ms ${v2} does not list A's component" "false" \
        "$(_iso_has_component "npm:ms:${v2}" "$comp_a")"

    local ids
    ids=$(api_get "/api/v1/artifacts?component_id=${comp_a}&per_page=200" 2>/dev/null | jq -c '[.data[]?.id]' || true)
    assert_eq "Components: ?component_id=A returns ms ${v1}" "true" \
        "$(printf '%s' "$ids" | jq --arg i "npm:ms:${v1}" 'any(.[]; . == $i)' 2>/dev/null || true)"
    assert_eq "Components: ?component_id=A does not return ms ${v2}" "false" \
        "$(printf '%s' "$ids" | jq --arg i "npm:ms:${v2}" 'any(.[]; . == $i)' 2>/dev/null || true)"
    assert_eq "Components: ?component_id=abc → 400" "400" \
        "$(admin_curl -s -o /dev/null -w "%{http_code}" "${E2E_ADMIN_URL}/api/v1/artifacts?component_id=abc" || true)"

    # Re-upload replaces A's inventory; B's stays.
    read -r comp_a run_a <<<"$(_iso_upload_sbom "$la" "iso-comp-a" "pkg:npm/ms@${v2}")" || true
    assert_eq "Components: A's second SBOM scan finishes" "done" "$(_iso_wait_scan_done "$run_a")"
    assert_eq "Components: re-upload removed A from ms ${v1}" "false" "$(_iso_has_component "npm:ms:${v1}" "$comp_a")"
    assert_eq "Components: re-upload maps A to ms ${v2}" "true" "$(_iso_has_component "npm:ms:${v2}" "$comp_a")"
    assert_eq "Components: B still mapped to ms ${v2}" "true" "$(_iso_has_component "npm:ms:${v2}" "$comp_b")"
}
