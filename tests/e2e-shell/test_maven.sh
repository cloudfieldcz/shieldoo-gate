#!/usr/bin/env bash
# test_maven.sh — Maven proxy e2e tests for Shieldoo Gate
# Sourced by run.sh; defines test_maven(). Do NOT set -e here.

test_maven() {
    log_section "Maven Proxy Tests"

    # ------------------------------------------------------------------
    # 0. Negative test: unauthenticated request must return 401 when auth enabled
    # ------------------------------------------------------------------
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" = "true" ]; then
        local noauth_status
        noauth_status=$(curl -s -o /dev/null -w "%{http_code}" "${E2E_MAVEN_URL}/org/apache/commons/commons-lang3/maven-metadata.xml")
        assert_eq "Maven: unauthenticated request returns 401" "401" "$noauth_status"
    fi

    # ------------------------------------------------------------------
    # 1. Maven metadata endpoint is accessible
    # ------------------------------------------------------------------
    assert_http_status "Maven: metadata for commons-lang3 returns HTTP 200" \
        "200" \
        "${E2E_MAVEN_URL}/org/apache/commons/commons-lang3/maven-metadata.xml"

    # ------------------------------------------------------------------
    # 2. POM file is downloadable
    # ------------------------------------------------------------------
    assert_http_status "Maven: POM for commons-lang3 3.14.0 returns HTTP 200" \
        "200" \
        "${E2E_MAVEN_URL}/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.pom"

    # ------------------------------------------------------------------
    # 3. JAR file is downloadable
    # ------------------------------------------------------------------
    assert_http_status "Maven: JAR for commons-lang3 3.14.0 returns HTTP 200" \
        "200" \
        "${E2E_MAVEN_URL}/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar"

    # ------------------------------------------------------------------
    # 4. Downloaded JAR is a valid zip (JARs are zip archives)
    # ------------------------------------------------------------------
    local workdir
    workdir=$(mktemp -d)
    local jar_path="${workdir}/commons-lang3-3.14.0.jar"

    if curl -sf "${E2E_CURL_AUTH[@]}" -o "$jar_path" \
        "${E2E_MAVEN_URL}/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar"; then
        if file "$jar_path" | grep -qi "zip\|jar\|java"; then
            log_pass "Maven: downloaded JAR is a valid archive"
        else
            log_fail "Maven: downloaded JAR is not a valid archive ($(file "$jar_path"))"
        fi
    else
        log_fail "Maven: failed to download JAR file"
    fi

    rm -rf "$workdir"

    # ------------------------------------------------------------------
    # 5. Artifacts registered in API (>= 1 with ecosystem=="maven")
    # ------------------------------------------------------------------
    local maven_count
    maven_count=$(api_jq "/api/v1/artifacts" \
        '[.data[] | select(.ecosystem == "maven")] | length')
    assert_gte "Maven: at least 1 maven artifact registered in API" 1 "$maven_count"

    # ------------------------------------------------------------------
    # 6. Audit log has SERVED events for maven artifacts
    # ------------------------------------------------------------------
    local maven_served
    maven_served=$(api_jq "/api/v1/audit?per_page=200&event_type=SERVED" \
        '[.data[] | select(.artifact_id | startswith("maven:"))] | length')
    assert_gte "Maven: at least 1 SERVED audit event for maven artifacts" 1 "$maven_served"

    # ------------------------------------------------------------------
    # 7. Gate logs contain scan pipeline entries for maven
    # ------------------------------------------------------------------
    local gate_logs
    gate_logs=$(docker_logs shieldoo-gate 2>/dev/null)

    if [[ "$gate_logs" == *"docker_logs not available"* ]]; then
        log_skip "Maven: gate logs inspection not available in container mode"
    elif grep -qiE "scan result|policy decision" <<< "$gate_logs"; then
        log_pass "Maven: gate logs contain scan pipeline entries"
    else
        log_fail "Maven: gate logs do not contain 'scan result' or 'policy decision' entries"
    fi

    test_maven_per_file_ids
}

# _mvn_file_sha256 <path> → lowercase hex sha256 of a file.
_mvn_file_sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    fi
}

# Two files of one GAV are separate artifacts (#411): after the main jar is
# cached, the -sources.jar request must return the sources bytes (not the
# cached main jar), and each file must come back unchanged from its own cache
# slot on the second fetch.
test_maven_per_file_ids() {
    local base="${E2E_MAVEN_URL}/org/slf4j/slf4j-api/2.0.13"
    local jar="slf4j-api-2.0.13.jar" src="slf4j-api-2.0.13-sources.jar"
    local workdir
    workdir=$(mktemp -d)

    local f ok=1
    for f in "${jar}" "${src}" "${jar}.2" "${src}.2"; do
        if ! curl -sf "${E2E_CURL_AUTH[@]}" --max-time 300 -o "${workdir}/${f}" "${base}/${f%.2}"; then
            log_skip "Maven per-file IDs: fetch of ${f%.2} failed (upstream or scanner unavailable)"
            ok=0
            break
        fi
    done
    if [ "$ok" = "1" ]; then
        local jar_sha src_sha
        jar_sha=$(_mvn_file_sha256 "${workdir}/${jar}")
        src_sha=$(_mvn_file_sha256 "${workdir}/${src}")
        if [ -n "$jar_sha" ] && [ "$jar_sha" != "$src_sha" ]; then
            log_pass "Maven per-file IDs: -sources.jar differs from the cached main jar"
        else
            log_fail "Maven per-file IDs: -sources.jar has the main jar's bytes (sha ${src_sha})"
        fi
        assert_eq "Maven per-file IDs: main jar unchanged on the second (cached) fetch" \
            "$jar_sha" "$(_mvn_file_sha256 "${workdir}/${jar}.2")"
        assert_eq "Maven per-file IDs: -sources.jar unchanged on the second (cached) fetch" \
            "$src_sha" "$(_mvn_file_sha256 "${workdir}/${src}.2")"
        assert_eq "Maven per-file IDs: main jar has its own artifact row" \
            "maven:org.slf4j:slf4j-api:2.0.13:${jar}" \
            "$(e2e_artifact_field "maven:org.slf4j:slf4j-api:2.0.13:${jar}" '.id // empty')"
        assert_eq "Maven per-file IDs: -sources.jar has its own artifact row" \
            "maven:org.slf4j:slf4j-api:2.0.13:${src}" \
            "$(e2e_artifact_field "maven:org.slf4j:slf4j-api:2.0.13:${src}" '.id // empty')"
    fi
    rm -rf "$workdir"
}
