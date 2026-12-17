#!/usr/bin/env bash
# test_followup_fixes.sh — follow-up fixes of the per-project-overrides epic
# (#382 / #403): artifact IDs that must be injective, so one project's or one
# package's verdict never leaks onto another, and the scan-pending refusal.
#
#   test_followup_maven_per_file     #411: jar and -sources.jar of one GAV are
#                                    two artifacts; per-file and version-scoped
#                                    manual quarantine; soft verdict + ALLOW in
#                                    A does not reach B. Every pass (incl. the
#                                    Azure Blob pass); soft/project steps need
#                                    PostgreSQL + proxy auth.
#   test_followup_npm_scoped_ids     #412: @types/ms gets npm:_5_types_ms:<v>,
#                                    never the legacy twin id npm:types_ms:<v>;
#                                    the encoded namespace cannot be requested
#                                    as an unscoped name; a quarantine on either
#                                    id never blocks the other; scoped tarballs
#                                    are cache hits.
#   test_followup_nuget_casing       #406: every casing of a NuGet id shares one
#                                    artifact, verdict and cache entry; only the
#                                    normalised {id}.{version}.nupkg is served
#                                    (non-normalised versions and other file
#                                    names 404 before any upstream call).
#   test_followup_gomod_case_paths   #413: Go module paths with uppercase
#                                    letters (GOPROXY '!' escaping) and
#                                    +incompatible versions are cached and the
#                                    second fetch is a cache hit with the same
#                                    bytes; overrides on Go paths are
#                                    case-sensitive per project.
#   test_followup_docker_push_scope  #414: pushed blobs are scoped to their
#                                    repository (HEAD/GET/manifest reference),
#                                    upload sessions are bound to their
#                                    repository, a known internal repository
#                                    never falls through to upstream; a push
#                                    to library/<x> (or any name resolving to
#                                    a Docker Hub official image) is refused
#                                    403 DENIED (#421).
#   test_followup_docker_push_ids    #414/#415/#416: team_a/app vs team/a_app
#                                    get distinct _push_ ids; a quarantine or
#                                    override on one never touches the other;
#                                    the override API refuses legacy names; a
#                                    tag move serves the new manifest with no
#                                    quarantine and drops the old layers.
#   test_followup_scan_pending_503   #395: a cached row waiting on a required
#                                    scanner answers 503 + Retry-After (and a
#                                    "scan pending (cached)" BLOCKED audit row);
#                                    a quarantine, a project DENY or any other
#                                    refusal never does. PostgreSQL passes.
#   test_followup_expired_override   #422: an expired, never revoked override
#                                    does not block re-creating it (201, the
#                                    expired row is revoked with an
#                                    OVERRIDE_REVOKED audit row); an active
#                                    one still answers 409. Admin API only.
#
# Every check uses fresh project labels and run-unique Docker repositories, so
# earlier suites and earlier runs cannot leak into the assertions. Package
# choices are small, stable public artifacts that are not used by any other
# suite: org.hamcrest:hamcrest-core:1.3, @types/ms@0.7.34,
# Microsoft.Extensions.Primitives 8.0.0, github.com/Azure/go-autorest
# v14.2.0+incompatible, github.com/Masterminds/semver v1.5.0,
# github.com/pkg/errors v0.9.1. A failed first fetch (upstream or scanner not
# available) skips the case; everything after it is a hard assertion.
#
# Sourced by run_all.sh, which runs with `set -euo pipefail`: every command
# that may fail is guarded (`|| true`, `if`), and every function returns 0.

_FU_GATE_LOG="/var/log/shieldoo-gate/gate.log"
_FU_RUN_ID=""

# ---------------------------------------------------------------------------
# Shared helpers (_fu_*)
# ---------------------------------------------------------------------------

# _fu_run_id — lowercase alphanumeric token unique to this run (Docker repo
# path components must be [a-z0-9]).
_fu_run_id() {
    if [ -z "$_FU_RUN_ID" ]; then
        _FU_RUN_ID="fu$(date +%s)$(( RANDOM % 1000 ))"
    fi
    printf '%s' "$_FU_RUN_ID"
}

# _fu_auth_on — 0 when requests can carry a project (proxy auth enabled).
_fu_auth_on() {
    [ "${SGW_PROXY_AUTH_ENABLED:-false}" = "true" ] && [ -n "${SGW_PROXY_TOKEN:-}" ]
}

# _fu_projects prefix → "label_a pid_a label_b pid_b" (fresh labels).
_fu_projects() {
    local la lb pa pb
    la=$(e2e_unique_label "$1-a")
    lb=$(e2e_unique_label "$1-b")
    pa=$(e2e_project_id "$la") || true
    pb=$(e2e_project_id "$lb") || true
    if [ -z "$pa" ] || [ -z "$pb" ]; then
        return 0
    fi
    echo "$la $pa $lb $pb"
}

# _fu_curl label [curl args...] — curl as project <label>; an empty label uses
# the default proxy credential (E2E_CURL_AUTH, empty in pass 1).
_fu_curl() {
    local label="$1"
    shift
    if [ -n "$label" ]; then
        curl -s --max-time 300 -u "${label}:${SGW_PROXY_TOKEN}" "$@"
    else
        curl -s --max-time 300 "${E2E_CURL_AUTH[@]}" "$@"
    fi
}

# _fu_code label url [curl args...] → HTTP status of a GET.
_fu_code() {
    local label="$1" url="$2"
    shift 2
    _fu_curl "$label" -o /dev/null -w '%{http_code}' "$@" "$url" || true
}

# _fu_head_code label url [curl args...] → HTTP status of a HEAD.
_fu_head_code() {
    local label="$1" url="$2"
    shift 2
    _fu_curl "$label" -I -o /dev/null -w '%{http_code}' "$@" "$url" || true
}

# _fu_fetch label url outfile → HTTP status; the body is written to outfile.
_fu_fetch() {
    _fu_curl "$1" -o "$3" -w '%{http_code}' "$2" || true
}

# _fu_first_fetch_ok desc code → 0 when the first fetch of a known-good
# package returned 200. Only answers that point at the network or upstream
# skip the case: 000 (no answer / timeout), 502 (the gate's "upstream fetch
# failed") and 504. Everything else fails: a gate block (403) or a gate
# 5xx on a known-good package is exactly the regression these checks exist
# to catch, so it must not turn into a green SKIP.
_fu_first_fetch_ok() {
    local desc="$1" code="$2"
    case "$code" in
        200) return 0 ;;
        000|502|504)
            log_skip "${desc} returned HTTP ${code} (upstream unreachable)" ;;
        *)
            log_fail "${desc} returned HTTP ${code}, expected 200 (gate block or gate error on a known-good package)" ;;
    esac
    return 1
}

# _fu_probe label method url [curl args...] →
#   "code|retry_after|error|artifact|reason"
# (body fields are empty for HEAD and for non-JSON bodies).
_fu_probe() {
    local label="$1" method="$2" url="$3" hdr body code ra err art reason
    shift 3
    hdr=$(mktemp)
    body=$(mktemp)
    if [ "$method" = "HEAD" ]; then
        code=$(_fu_curl "$label" -I -D "$hdr" -o /dev/null -w '%{http_code}' "$@" "$url") || true
    else
        code=$(_fu_curl "$label" -X "$method" -D "$hdr" -o "$body" -w '%{http_code}' "$@" "$url") || true
    fi
    ra=$(grep -i '^retry-after:' "$hdr" 2>/dev/null | head -n1 | tr -d '\r' | awk '{print $2}') || true
    err=$(jq -r '.error // empty' <"$body" 2>/dev/null) || true
    art=$(jq -r '.artifact // empty' <"$body" 2>/dev/null) || true
    reason=$(jq -r '.reason // empty' <"$body" 2>/dev/null) || true
    rm -f "$hdr" "$body"
    printf '%s|%s|%s|%s|%s' "${code:-000}" "$ra" "$err" "$art" "$reason"
}

# _fu_sha_file path / _fu_sha_str string → lowercase hex sha256.
_fu_sha_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" 2>/dev/null | awk '{print $1}' || true
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" 2>/dev/null | awk '{print $1}' || true
    else
        openssl dgst -sha256 "$1" 2>/dev/null | awk '{print $NF}' || true
    fi
}
_fu_sha_str() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | awk '{print $1}' || true
    elif command -v shasum >/dev/null 2>&1; then
        printf '%s' "$1" | shasum -a 256 | awk '{print $1}' || true
    else
        printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}' || true
    fi
}

# _fu_field artifact_id jq_filter — one field of GET /artifacts/{id}; empty
# when the artifact does not exist.
_fu_field() {
    e2e_artifact_field "$1" "$2"
}

# _fu_status artifact_id → "STATUS|reason" (empty when there is no row).
_fu_status() {
    _fu_field "$1" 'if .status == null then empty else "\(.status.status)|\(.status.quarantine_reason // "")" end'
}

# _fu_seed artifact_id status reason — set the shared verdict in the DB
# (PostgreSQL passes). Returns non-zero when the update fails or hits no row.
_fu_seed() {
    local id="${1//\'/\'\'}" st="$2" reason="${3//\'/\'\'}" n
    if [ -n "$3" ]; then
        n=$(db_exec "WITH u AS (UPDATE artifact_status SET status='${st}', quarantine_reason='${reason}', quarantined_at=NOW(), released_at=NULL WHERE artifact_id='${id}' RETURNING 1) SELECT COUNT(*) FROM u") || return 1
    else
        n=$(db_exec "WITH u AS (UPDATE artifact_status SET status='${st}', quarantine_reason='', quarantined_at=NULL, released_at=NULL WHERE artifact_id='${id}' RETURNING 1) SELECT COUNT(*) FROM u") || return 1
    fi
    [ "$n" = "1" ]
}

# _fu_reset_clean artifact_id — put a seeded verdict back to CLEAN.
_fu_reset_clean() {
    if ! _fu_seed "$1" CLEAN ""; then
        log_fail "cannot reset the shared status of ${1} to CLEAN"
    fi
}

# _fu_api_quarantine artifact_id [json_body] → "code|artifact_id|scope|error"
_fu_api_quarantine() {
    local body out code
    out=$(mktemp)
    if [ -n "${2:-}" ]; then
        code=$(admin_curl -s -o "$out" -w '%{http_code}' -X POST -H "Content-Type: application/json" \
            -d "$2" "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$1")/quarantine") || true
    else
        code=$(admin_curl -s -o "$out" -w '%{http_code}' -X POST \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$1")/quarantine") || true
    fi
    body=$(jq -r '"\(.artifact_id // "")|\(.scope // "")|\(.error // "")"' <"$out" 2>/dev/null) || true
    rm -f "$out"
    printf '%s|%s' "${code:-000}" "${body:-||}"
}

# _fu_api_delete artifact_id → HTTP status of DELETE /artifacts/{id}.
_fu_api_delete() {
    admin_curl -s -o /dev/null -w '%{http_code}' -X DELETE \
        "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$1")" || true
}

# _fu_api_release artifact_id project_id → "code|error"
_fu_api_release() {
    local out code err
    out=$(mktemp)
    code=$(admin_curl -s -o "$out" -w '%{http_code}' -X POST -H "Content-Type: application/json" \
        -d "{\"project_id\":$2}" "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$1")/release") || true
    err=$(jq -r '.error // empty' <"$out" 2>/dev/null) || true
    rm -f "$out"
    printf '%s|%s' "${code:-000}" "$err"
}

# _fu_override_names project_id → names of the project's active overrides.
_fu_override_names() {
    api_get "/api/v1/overrides?project_id=$1&active=true&per_page=200" 2>/dev/null \
        | jq -r '.data[]? | select(.revoked != true) | .name' 2>/dev/null || true
}

# _fu_log_hits message artifact_id → number of gate log lines with both, or
# empty when the gate log is not readable (host mode). zerolog's console
# writer sorts fields, so "artifact=<id>" is followed by " client=...".
_fu_log_hits() {
    if [ ! -r "$_FU_GATE_LOG" ]; then
        return 0
    fi
    sleep 1
    grep -F -- "$1" "$_FU_GATE_LOG" 2>/dev/null | grep -cF -- "${2} " 2>/dev/null || true
}

# _fu_assert_cache_hit desc before message artifact_id — a cache-hit log line
# for artifact_id was written since <before> (skip without a gate log).
_fu_assert_cache_hit() {
    local desc="$1" before="$2" now
    if [ -z "$before" ]; then
        log_skip "${desc}: gate log not readable (host mode)"
        return 0
    fi
    now=$(_fu_log_hits "$3" "$4")
    assert_gte "$desc" "$(( before + 1 ))" "${now:-0}"
}

# _fu_audit_reason_count event artifact_id reason [project_id] → rows in
# audit_log (PostgreSQL), waiting up to 5 s for the async audit writer.
_fu_audit_reason_count() {
    local ev="$1" id="${2//\'/\'\'}" reason="${3//\'/\'\'}" pid="${4:-}" n="" clause=""
    [ -n "$pid" ] && clause=" AND project_id=${pid}"
    for _ in 1 2 3 4 5; do
        sleep 1
        n=$(db_exec "SELECT COUNT(*) FROM audit_log WHERE event_type='${ev}' AND artifact_id='${id}' AND reason='${reason}'${clause}") || true
        if [ -n "$n" ] && [ "$n" -gt 0 ] 2>/dev/null; then
            break
        fi
    done
    echo "${n:-0}"
}

# _fu_not_refused_with desc outcome_probe artifact_id — pass unless the probe
# ("code|ra|error|artifact|reason") is a gate refusal naming artifact_id.
_fu_not_refused_with() {
    local desc="$1" probe="$2" id="$3" code err art
    code=$(cut -d'|' -f1 <<<"$probe")
    err=$(cut -d'|' -f3 <<<"$probe")
    art=$(cut -d'|' -f4 <<<"$probe")
    if [[ "$code" =~ ^(403|410|503)$ ]] && [ -n "$err" ] && [ "$art" = "$id" ]; then
        log_fail "${desc}: refused with ${id} (HTTP ${code} ${err})"
    else
        log_pass "${desc} (HTTP ${code}${art:+, refusal names ${art}})"
    fi
}

# _fu_docker_escape string — bash mirror of model.dockerEscape (#414/#415).
_fu_docker_escape() {
    local LC_ALL=C s="$1" out="" c i
    for (( i = 0; i < ${#s}; i++ )); do
        c="${s:i:1}"
        case "$c" in
            [abcdefghijklmnopqrstuvwxyz0123456789.-]) out+="$c" ;;
            _) out+="_u" ;;
            /) out+="_s" ;;
            :) out+="_c" ;;
            @) out+="_a" ;;
            [ABCDEFGHIJKLMNOPQRSTUVWXYZ]) out+="_x$(printf '%s' "$c" | tr '[:upper:]' '[:lower:]')" ;;
            *) out+=$(printf '_h%06x' "'$c") ;;
        esac
    done
    printf '%s' "$out"
}

# _fu_push_blob repo digest content → HTTP status of a monolithic upload
# (POST session + PUT ?digest=) as the default proxy credential.
_fu_push_blob() {
    local repo="$1" digest="$2" content="$3" loc
    loc=$(_fu_curl "" -D - -o /dev/null -X POST "${E2E_DOCKER_URL}/v2/${repo}/blobs/uploads/" \
        | grep -i '^Location:' | tr -d '\r' | awk '{print $2}') || true
    if [ -z "$loc" ]; then
        echo "000"
        return 0
    fi
    case "$loc" in
        http*) : ;;
        *) loc="${E2E_DOCKER_URL}${loc}" ;;
    esac
    _fu_curl "" -o /dev/null -w '%{http_code}' -X PUT --data-binary "$content" "${loc}?digest=${digest}" || true
}

# _fu_image marker → "cfg_json|layer|manifest_json|cfg_digest|layer_digest|manifest_digest"
# A tiny self-contained image whose content is unique to <marker>.
_fu_image() {
    local cfg layer cd ld man md
    cfg="{\"architecture\":\"amd64\",\"os\":\"linux\",\"config\":{\"Labels\":{\"e2e\":\"$1\"}},\"rootfs\":{\"type\":\"layers\",\"diff_ids\":[]}}"
    layer="shieldoo-followup-layer-$1"
    cd="sha256:$(_fu_sha_str "$cfg")"
    ld="sha256:$(_fu_sha_str "$layer")"
    man=$(printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"%s","size":%d},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"%s","size":%d}]}' \
        "$cd" "${#cfg}" "$ld" "${#layer}")
    md="sha256:$(_fu_sha_str "$man")"
    printf '%s|%s|%s|%s|%s|%s' "$cfg" "$layer" "$man" "$cd" "$ld" "$md"
}

# _fu_push_image repo tag marker → "code manifest_digest config_digest layer_digest"
# code is the manifest PUT status, or the failing blob upload status
# prefixed with "blob" (e.g. blob403).
_fu_push_image() {
    local repo="$1" tag="$2" img cfg layer man cd ld md code
    img=$(_fu_image "$3")
    IFS='|' read -r cfg layer man cd ld md <<<"$img" || true
    code=$(_fu_push_blob "$repo" "$cd" "$cfg")
    if [ "$code" != "201" ]; then
        echo "blob${code} ${md} ${cd} ${ld}"
        return 0
    fi
    code=$(_fu_push_blob "$repo" "$ld" "$layer")
    if [ "$code" != "201" ]; then
        echo "blob${code} ${md} ${cd} ${ld}"
        return 0
    fi
    code=$(_fu_curl "" -o /dev/null -w '%{http_code}' -X PUT \
        -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        --data-binary "$man" "${E2E_DOCKER_URL}/v2/${repo}/manifests/${tag}") || true
    echo "${code:-000} ${md} ${cd} ${ld}"
}

# _fu_push_ok desc code → 0 when a push step answered 201. config.e2e.yaml
# enables push in every pass, so any other answer is a regression (FAIL); only
# an unreachable gate or a gateway error (000/502/504) is a SKIP. Returns 1 for
# every non-201 so the caller stops the case.
_fu_push_ok() {
    local desc="$1" code="$2"
    case "$code" in
        201) return 0 ;;
        000|blob000|502|blob502|504|blob504)
            log_skip "${desc}: push returned ${code} (gate unreachable)" ;;
        *)
            log_fail "${desc}: push returned ${code}, expected 201" ;;
    esac
    return 1
}

# _fu_push_denied repo → "status|registry error code" of a blob-upload POST.
_fu_push_denied() {
    local body code rc
    body=$(mktemp)
    code=$(_fu_curl "" -o "$body" -w '%{http_code}' -X POST "${E2E_DOCKER_URL}/v2/$1/blobs/uploads/") || true
    rc=$(jq -r '.errors[0].code // empty' <"$body" 2>/dev/null) || true
    rm -f "$body"
    printf '%s|%s' "${code:-000}" "$rc"
}

# _fu_manifest label method repo ref → "code|docker-content-digest|registry error code"
_fu_manifest() {
    local label="$1" method="$2" url="${E2E_DOCKER_URL}/v2/$3/manifests/$4" hdr body code dg rc
    hdr=$(mktemp)
    body=$(mktemp)
    if [ "$method" = "HEAD" ]; then
        code=$(_fu_curl "$label" -I -D "$hdr" -o /dev/null -w '%{http_code}' "$url") || true
    else
        code=$(_fu_curl "$label" -D "$hdr" -o "$body" -w '%{http_code}' "$url") || true
    fi
    dg=$(grep -i '^docker-content-digest:' "$hdr" 2>/dev/null | head -n1 | tr -d '\r' | awk '{print $2}') || true
    rc=$(jq -r '.errors[0].code // empty' <"$body" 2>/dev/null) || true
    rm -f "$hdr" "$body"
    printf '%s|%s|%s' "${code:-000}" "$dg" "$rc"
}

# ---------------------------------------------------------------------------
# 1. Maven per-file artifact IDs (#411)
# ---------------------------------------------------------------------------
test_followup_maven_per_file() {
    log_section "Follow-up #411: Maven per-file IDs, per-file and version-scoped quarantine"
    local g="org.hamcrest" art="hamcrest-core" v="1.3"
    local base="${E2E_MAVEN_URL}/org/hamcrest/hamcrest-core/1.3"
    local jar="hamcrest-core-1.3.jar" src="hamcrest-core-1.3-sources.jar"
    local jar_url="${base}/${jar}" src_url="${base}/${src}"
    local jar_id="maven:${g}:${art}:${v}:${jar}" src_id="maven:${g}:${art}:${v}:${src}"
    local gav_id="maven:${g}:${art}:${v}"
    local A="" B="" la="" pa="" lb="" pb=""
    if _fu_auth_on; then
        read -r la pa lb pb <<<"$(_fu_projects fu-mvn)" || true
        if [ -z "$pb" ]; then
            log_fail "Maven per-file: cannot create projects A/B"
            return 0
        fi
        A="$la"
        B="$lb"
        log_info "Maven per-file: A=${la} (${pa}) B=${lb} (${pb})"
    fi

    local work code
    work=$(mktemp -d)
    code=$(_fu_fetch "$A" "$jar_url" "${work}/jar1")
    if ! _fu_first_fetch_ok "Maven per-file: ${jar}" "$code"; then
        rm -rf "$work"
        return 0
    fi
    code=$(_fu_fetch "$A" "$src_url" "${work}/src1")
    if ! _fu_first_fetch_ok "Maven per-file: ${src}" "$code"; then
        rm -rf "$work"
        return 0
    fi

    # 1. Two files of one GAV are two artifact rows with their own bytes.
    local jar_sha src_sha
    jar_sha=$(_fu_sha_file "${work}/jar1")
    src_sha=$(_fu_sha_file "${work}/src1")
    if [ -n "$jar_sha" ] && [ "$jar_sha" != "$src_sha" ]; then
        log_pass "Maven per-file: -sources.jar bytes differ from the main jar"
    else
        log_fail "Maven per-file: -sources.jar served the main jar's bytes (sha ${src_sha})"
    fi
    assert_eq "Maven per-file: main jar has its own row ${jar_id}" "$jar_id" "$(_fu_field "$jar_id" '.id // empty')"
    assert_eq "Maven per-file: -sources.jar has its own row ${src_id}" "$src_id" "$(_fu_field "$src_id" '.id // empty')"
    assert_eq "Maven per-file: jar row records the served sha256" "$jar_sha" "$(_fu_field "$jar_id" '.sha256 // empty')"
    assert_eq "Maven per-file: sources row records the served sha256" "$src_sha" "$(_fu_field "$src_id" '.sha256 // empty')"
    assert_eq "Maven per-file: both rows carry the GAV name" "${g}:${art}|${g}:${art}" \
        "$(_fu_field "$jar_id" '.name // empty')|$(_fu_field "$src_id" '.name // empty')"
    assert_eq "Maven per-file: no version-level (GAV) row is written by a fetch" "" "$(_fu_field "$gav_id" '.id // empty')"

    # Each second fetch comes from its own cache slot.
    local hj hs
    hj=$(_fu_log_hits "maven: serving from cache" "$jar_id")
    hs=$(_fu_log_hits "maven: serving from cache" "$src_id")
    assert_eq "Maven per-file: second jar fetch returns 200" "200" "$(_fu_fetch "$A" "$jar_url" "${work}/jar2")"
    assert_eq "Maven per-file: second sources fetch returns 200" "200" "$(_fu_fetch "$A" "$src_url" "${work}/src2")"
    assert_eq "Maven per-file: second jar fetch has the same bytes" "$jar_sha" "$(_fu_sha_file "${work}/jar2")"
    assert_eq "Maven per-file: second sources fetch has the same bytes" "$src_sha" "$(_fu_sha_file "${work}/src2")"
    _fu_assert_cache_hit "Maven per-file: second jar fetch is a cache hit" "$hj" "maven: serving from cache" "$jar_id"
    _fu_assert_cache_hit "Maven per-file: second sources fetch is a cache hit" "$hs" "maven: serving from cache" "$src_id"
    local jar_st0
    jar_st0=$(_fu_status "$jar_id")

    # 2. Per-file manual (hard) quarantine of -sources.jar blocks that file only.
    local q
    q=$(_fu_api_quarantine "$src_id" "")
    assert_eq "Maven per-file: quarantine of the -sources.jar returns 200, scope file" "200|${src_id}|file" \
        "$(cut -d'|' -f1-3 <<<"$q")"
    e2e_assert_blocked "Maven per-file: -sources.jar blocked for A after its quarantine" "$(e2e_gate_outcome "$A" GET "$src_url")"
    e2e_assert_blocked "Maven per-file: -sources.jar blocked for B after its quarantine" "$(e2e_gate_outcome "$B" GET "$src_url")"
    assert_eq "Maven per-file: main jar still served to A" "200" "$(_fu_code "$A" "$jar_url")"
    assert_eq "Maven per-file: main jar still served to B" "200" "$(_fu_code "$B" "$jar_url")"
    assert_eq "Maven per-file: main jar status untouched by the sources quarantine" "$jar_st0" "$(_fu_status "$jar_id")"
    assert_eq "Maven per-file: GAV row still absent after a file quarantine" "" "$(_fu_field "$gav_id" '.id // empty')"
    if [ -n "$pa" ]; then
        assert_eq "Maven per-file: release of the hard file quarantine for A returns 409 hard_quarantine" "409|hard_quarantine" \
            "$(_fu_api_release "$src_id" "$pa")"
    fi
    assert_eq "Maven per-file: delete of the quarantined -sources.jar returns 200" "200" "$(_fu_api_delete "$src_id")"
    assert_eq "Maven per-file: -sources.jar served again after delete + fresh scan" "200" "$(_fu_fetch "$B" "$src_url" "${work}/src3")"
    assert_eq "Maven per-file: re-fetched -sources.jar has its own bytes" "$src_sha" "$(_fu_sha_file "${work}/src3")"

    # 3. Soft verdict on the main jar + ALLOW in A: A only, sources unaffected.
    if [ -z "$pa" ]; then
        log_skip "Maven per-file: project soft-verdict case needs proxy auth"
    elif ! db_available; then
        log_skip "Maven per-file: project soft-verdict case needs PostgreSQL to seed the verdict"
    elif ! _fu_seed "$jar_id" QUARANTINED "soft quarantine: e2e followup maven"; then
        log_fail "Maven per-file: cannot seed the soft verdict on ${jar_id}"
    else
        e2e_assert_blocked "Maven per-file: soft jar verdict blocks B" "$(e2e_gate_outcome "$B" GET "$jar_url")"
        e2e_assert_blocked "Maven per-file: soft jar verdict blocks A without an override" "$(e2e_gate_outcome "$A" GET "$jar_url")"
        assert_eq "Maven per-file: B still gets the -sources.jar (own verdict)" "200" "$(_fu_code "$B" "$src_url")"
        local oid
        oid=$(e2e_create_override "$pa" maven "${g}:${art}" allow version "$v")
        if [ -z "$oid" ]; then
            log_fail "Maven per-file: ALLOW override for A failed"
        else
            assert_eq "Maven per-file: A with ALLOW gets the jar" "200" "$(_fu_code "$A" "$jar_url")"
            e2e_assert_blocked "Maven per-file: B stays blocked on the jar after A was served" "$(e2e_gate_outcome "$B" GET "$jar_url")"
            assert_eq "Maven per-file: A still gets the jar after B's block" "200" "$(_fu_code "$A" "$jar_url")"
            assert_eq "Maven per-file: B gets the -sources.jar while the jar is soft-quarantined" "200" "$(_fu_code "$B" "$src_url")"
            assert_eq "Maven per-file: jar keeps the soft verdict" "QUARANTINED|soft quarantine: e2e followup maven" "$(_fu_status "$jar_id")"
            assert_eq "Maven per-file: -sources.jar verdict is not the jar's" "no" \
                "$( [ "$(_fu_status "$src_id" | cut -d'|' -f1)" = "QUARANTINED" ] && echo yes || echo no)"
            assert_gte "Maven per-file: SERVED_UNDER_OVERRIDE for the jar with A's project" 1 \
                "$(e2e_audit_count SERVED_UNDER_OVERRIDE "$jar_id" "$pa")"
            assert_eq "Maven per-file: no SERVED_UNDER_OVERRIDE for B" "0" "$(e2e_audit_count_now SERVED_UNDER_OVERRIDE "$jar_id" "$pb")"
            assert_eq "Maven per-file: B has no override for ${g}:${art}" "" \
                "$(_fu_override_names "$pb" | grep -xF "${g}:${art}" || true)"
            assert_eq "Maven per-file: revoke A's ALLOW returns 200" "200" "$(e2e_revoke_override "$oid")"
            e2e_assert_blocked "Maven per-file: A blocked again after revoke" "$(e2e_gate_outcome "$A" GET "$jar_url")"
        fi
        _fu_reset_clean "$jar_id"
        assert_eq "Maven per-file: B gets the jar once the verdict is CLEAN again" "200" "$(_fu_code "$B" "$jar_url")"
    fi

    # 4. Version-scoped manual quarantine (bd8c85f): every file of the GAV.
    assert_eq "Maven per-file: scope=version on a non per-file id returns 400" "400" \
        "$(_fu_api_quarantine "$gav_id" '{"scope":"version"}' | cut -d'|' -f1)"
    assert_eq "Maven per-file: unknown quarantine scope returns 400" "400" \
        "$(_fu_api_quarantine "$jar_id" '{"scope":"everything"}' | cut -d'|' -f1)"
    q=$(_fu_api_quarantine "$jar_id" '{"scope":"version"}')
    assert_eq "Maven per-file: version-scoped quarantine returns 200 on the GAV row" "200|${gav_id}|version" \
        "$(cut -d'|' -f1-3 <<<"$q")"
    assert_eq "Maven per-file: GAV row holds the hard version quarantine" \
        "QUARANTINED|manual quarantine via API (all files of the version)" "$(_fu_status "$gav_id")"
    e2e_assert_blocked "Maven per-file: version quarantine blocks the jar for A (cache hit)" "$(e2e_gate_outcome "$A" GET "$jar_url")"
    e2e_assert_blocked "Maven per-file: version quarantine blocks the jar for B (cache hit)" "$(e2e_gate_outcome "$B" GET "$jar_url")"
    e2e_assert_blocked "Maven per-file: version quarantine blocks the -sources.jar for A" "$(e2e_gate_outcome "$A" GET "$src_url")"
    e2e_assert_blocked "Maven per-file: version quarantine blocks the -sources.jar for B" "$(e2e_gate_outcome "$B" GET "$src_url")"
    assert_eq "Maven per-file: per-file rows keep their own status under a version quarantine" "no|no" \
        "$( [ "$(_fu_status "$jar_id" | cut -d'|' -f1)" = "QUARANTINED" ] && echo yes || echo no)|$( [ "$(_fu_status "$src_id" | cut -d'|' -f1)" = "QUARANTINED" ] && echo yes || echo no)"
    assert_eq "Maven per-file: a second version quarantine returns 409 hard_quarantine" "409" \
        "$(_fu_api_quarantine "$src_id" '{"scope":"version"}' | cut -d'|' -f1)"
    if [ -n "$pa" ]; then
        assert_eq "Maven per-file: release of the version quarantine for A returns 409 hard_quarantine" "409|hard_quarantine" \
            "$(_fu_api_release "$gav_id" "$pa")"
    fi
    hj=$(_fu_log_hits "maven: serving from cache" "$jar_id")
    assert_eq "Maven per-file: delete of the GAV row returns 200" "200" "$(_fu_api_delete "$gav_id")"
    assert_eq "Maven per-file: jar served again after the GAV row is deleted" "200" "$(_fu_code "$A" "$jar_url")"
    assert_eq "Maven per-file: -sources.jar served again after the GAV row is deleted" "200" "$(_fu_code "$B" "$src_url")"
    # Exact-depth cache delete: removing the GAV id must not remove the
    # per-file objects nested under it.
    _fu_assert_cache_hit "Maven per-file: jar is still a cache hit after the GAV delete" "$hj" "maven: serving from cache" "$jar_id"

    rm -rf "$work"
    return 0
}

# ---------------------------------------------------------------------------
# 2. npm scoped artifact IDs (#412)
# ---------------------------------------------------------------------------
test_followup_npm_scoped_ids() {
    log_section "Follow-up #412: npm scoped artifact IDs never collide with an unscoped twin"
    local ver="0.7.34"
    local scoped_url="${E2E_NPM_URL}/@types/ms/-/ms-${ver}.tgz"
    local twin_url="${E2E_NPM_URL}/types_ms/-/types_ms-${ver}.tgz"
    local sid="npm:_5_types_ms:${ver}" legacy_id="npm:types_ms:${ver}"
    local A="" B="" la="" pa="" lb="" pb=""
    if _fu_auth_on; then
        read -r la pa lb pb <<<"$(_fu_projects fu-npm)" || true
        if [ -z "$pb" ]; then
            log_fail "npm scoped ids: cannot create projects A/B"
            return 0
        fi
        A="$la"
        B="$lb"
        log_info "npm scoped ids: A=${la} (${pa}) B=${lb} (${pb})"
    fi

    # The encoded scoped namespace cannot be addressed as an unscoped name
    # (no upstream call, so these run even when npmjs is down).
    assert_eq "npm scoped ids: unscoped metadata for the encoded name returns 400" "400" \
        "$(_fu_code "$A" "${E2E_NPM_URL}/_5_types_ms")"
    assert_eq "npm scoped ids: unscoped version metadata for the encoded name returns 400" "400" \
        "$(_fu_code "$A" "${E2E_NPM_URL}/_5_types_ms/${ver}")"
    assert_eq "npm scoped ids: unscoped tarball for the encoded name returns 400" "400" \
        "$(_fu_code "$A" "${E2E_NPM_URL}/_5_types_ms/-/_5_types_ms-${ver}.tgz")"
    assert_eq "npm scoped ids: unscoped tarball starting with '.' returns 400" "400" \
        "$(_fu_code "$A" "${E2E_NPM_URL}/.types_ms/-/.types_ms-${ver}.tgz")"

    local work code
    work=$(mktemp -d)
    code=$(_fu_fetch "$A" "$scoped_url" "${work}/t1")
    if ! _fu_first_fetch_ok "npm scoped ids: @types/ms@${ver}" "$code"; then
        rm -rf "$work"
        return 0
    fi
    local sha
    sha=$(_fu_sha_file "${work}/t1")
    assert_eq "npm scoped ids: @types/ms is stored as ${sid}" "$sid" "$(_fu_field "$sid" '.id // empty')"
    assert_eq "npm scoped ids: the row keeps the scoped package name" "@types/ms" "$(_fu_field "$sid" '.name // empty')"
    assert_eq "npm scoped ids: the row records the served sha256" "$sha" "$(_fu_field "$sid" '.sha256 // empty')"
    assert_eq "npm scoped ids: no row under the legacy twin id ${legacy_id}" "" "$(_fu_field "$legacy_id" '.id // empty')"

    # Before the fix scoped tarballs were never cache hits (the Put key was
    # built from the '@scope/name' name, the Get key from the id).
    local h
    h=$(_fu_log_hits "npm: serving from cache" "$sid")
    assert_eq "npm scoped ids: second fetch returns 200" "200" "$(_fu_fetch "$A" "$scoped_url" "${work}/t2")"
    assert_eq "npm scoped ids: second fetch has the same bytes" "$sha" "$(_fu_sha_file "${work}/t2")"
    _fu_assert_cache_hit "npm scoped ids: second scoped fetch is a cache hit" "$h" "npm: serving from cache" "$sid"

    # A hard quarantine under the legacy twin id never blocks the scoped package.
    if ! db_available; then
        log_skip "npm scoped ids: legacy-twin quarantine needs PostgreSQL to create the twin row"
    else
        local ins
        ins=$(db_exec "INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path) VALUES ('${legacy_id}', 'npm', 'types_ms', '${ver}', '', '', 0, NOW(), NOW(), '') ON CONFLICT (id) DO NOTHING RETURNING 1" | head -n1) || true
        if [ "$ins" != "1" ]; then
            log_fail "npm scoped ids: cannot create the legacy twin row ${legacy_id}"
        else
            assert_eq "npm scoped ids: hard quarantine of the legacy twin id returns 200" "200" \
                "$(_fu_api_quarantine "$legacy_id" "" | cut -d'|' -f1)"
            assert_eq "npm scoped ids: @types/ms still served to A under a twin quarantine" "200" "$(_fu_code "$A" "$scoped_url")"
            assert_eq "npm scoped ids: @types/ms still served to B under a twin quarantine" "200" "$(_fu_code "$B" "$scoped_url")"
            local p pc part
            p=$(_fu_probe "$B" GET "$twin_url")
            pc=$(cut -d'|' -f1 <<<"$p")
            part=$(cut -d'|' -f4 <<<"$p")
            if [ "$pc" = "403" ] && [ "$part" = "$legacy_id" ]; then
                log_pass "npm scoped ids: the unscoped twin is refused with its own id"
            elif [ "$pc" = "403" ] && [ "$part" = "npm:types_ms:*" ]; then
                log_pass "npm scoped ids: the unscoped twin is refused by its own typosquat row (pre-scan runs first)"
            else
                log_fail "npm scoped ids: the unscoped twin got HTTP ${pc} (refusal names '${part}'), expected a 403 under its own id"
            fi
            assert_eq "npm scoped ids: the scoped status is untouched by the twin quarantine" "CLEAN" "$(_fu_status "$sid" | cut -d'|' -f1)"
            assert_eq "npm scoped ids: delete of the legacy twin row returns 200" "200" "$(_fu_api_delete "$legacy_id")"
        fi
    fi

    # Soft verdict on the scoped id + an ALLOW for A made from the artifact.
    if [ -z "$pa" ]; then
        log_skip "npm scoped ids: project soft-verdict case needs proxy auth"
    elif ! db_available; then
        log_skip "npm scoped ids: project soft-verdict case needs PostgreSQL to seed the verdict"
    elif ! _fu_seed "$sid" QUARANTINED "soft quarantine: e2e followup npm"; then
        log_fail "npm scoped ids: cannot seed the soft verdict on ${sid}"
    else
        e2e_assert_blocked "npm scoped ids: soft verdict blocks B" "$(e2e_gate_outcome "$B" GET "$scoped_url")"
        local out oid
        out=$(admin_curl -s -X POST -H "Content-Type: application/json" \
            -d "{\"project_id\":${pa},\"scope\":\"version\",\"reason\":\"e2e followup npm\"}" \
            "${E2E_ADMIN_URL}/api/v1/artifacts/$(e2e_urlencode "$sid")/override") || true
        oid=$(jq -r '.id // empty' <<<"$out" 2>/dev/null) || true
        if [ -z "$oid" ]; then
            log_fail "npm scoped ids: override from the artifact for A failed (${out})"
        else
            assert_eq "npm scoped ids: the override from the artifact names @types/ms (not types_ms)" "@types/ms" \
                "$(_fu_override_names "$pa" | grep -x -e '@types/ms' -e 'types_ms' | head -n1 || true)"
            assert_eq "npm scoped ids: A with ALLOW gets @types/ms" "200" "$(_fu_code "$A" "$scoped_url")"
            e2e_assert_blocked "npm scoped ids: B stays blocked after A was served" "$(e2e_gate_outcome "$B" GET "$scoped_url")"
            _fu_not_refused_with "npm scoped ids: B's unscoped twin request is not refused with the scoped verdict" \
                "$(_fu_probe "$B" GET "$twin_url")" "$sid"
            assert_eq "npm scoped ids: B has no override for @types/ms" "" \
                "$(_fu_override_names "$pb" | grep -xF '@types/ms' || true)"
            assert_eq "npm scoped ids: revoke A's ALLOW returns 200" "200" "$(e2e_revoke_override "$oid")"
        fi
        _fu_reset_clean "$sid"
    fi

    # Hard quarantine of the scoped id: the unscoped twin is not refused with it.
    assert_eq "npm scoped ids: hard quarantine of @types/ms returns 200" "200" \
        "$(_fu_api_quarantine "$sid" "" | cut -d'|' -f1)"
    e2e_assert_blocked "npm scoped ids: @types/ms blocked for A" "$(e2e_gate_outcome "$A" GET "$scoped_url")"
    e2e_assert_blocked "npm scoped ids: @types/ms blocked for B" "$(e2e_gate_outcome "$B" GET "$scoped_url")"
    _fu_not_refused_with "npm scoped ids: the unscoped twin is not refused with the scoped quarantine" \
        "$(_fu_probe "$A" GET "$twin_url")" "$sid"
    # The twin probe is a request for the real unscoped name 'types_ms', so it
    # may leave its own placeholder row (PENDING_SCAN after the upstream miss);
    # it must never carry the scoped package's quarantine.
    local twin_status
    twin_status=$(_fu_status "$legacy_id" | cut -d'|' -f1)
    if [ "$twin_status" = "QUARANTINED" ]; then
        log_fail "npm scoped ids: the scoped quarantine leaked to the legacy twin id ${legacy_id}"
    else
        log_pass "npm scoped ids: the legacy twin id does not carry the scoped quarantine (status '${twin_status:-none}')"
    fi
    assert_eq "npm scoped ids: delete of the quarantined @types/ms returns 200" "200" "$(_fu_api_delete "$sid")"
    assert_eq "npm scoped ids: @types/ms served again after delete + fresh scan" "200" "$(_fu_code "$B" "$scoped_url")"

    rm -rf "$work"
    return 0
}

# ---------------------------------------------------------------------------
# 3. NuGet canonical ids and versions (#406)
# ---------------------------------------------------------------------------
test_followup_nuget_casing() {
    log_section "Follow-up #406: NuGet id casing shares one artifact; only normalised versions"
    local id_mixed="Microsoft.Extensions.Primitives" id="microsoft.extensions.primitives" ver="8.0.0"
    local cid="nuget:${id}:${ver}"
    local fc="${E2E_NUGET_URL}/v3-flatcontainer"
    local u_mixed="${fc}/${id_mixed}/${ver}/${id_mixed}.${ver}.nupkg"
    local u_lower="${fc}/${id}/${ver}/${id}.${ver}.nupkg"
    local u_upper="${fc}/MICROSOFT.EXTENSIONS.PRIMITIVES/${ver}/${id}.${ver}.NUPKG"
    local A="" B="" la="" pa="" lb="" pb=""
    if _fu_auth_on; then
        read -r la pa lb pb <<<"$(_fu_projects fu-nuget)" || true
        if [ -z "$pb" ]; then
            log_fail "NuGet casing: cannot create projects A/B"
            return 0
        fi
        A="$la"
        B="$lb"
        log_info "NuGet casing: A=${la} (${pa}) B=${lb} (${pb})"
    fi

    # Only {id}.{version}.nupkg with a normalised version is served; all of
    # these are refused before any upstream call.
    local p badv work code sha
    for badv in "8.0.0.0" "08.0.0" "8.0" "8.00.0"; do
        p=$(_fu_probe "$A" GET "${fc}/${id}/${badv}/${id}.${badv}.nupkg")
        assert_eq "NuGet casing: non-normalised version ${badv} returns 404 (not normalised)" \
            "404|version is not in NuGet normalised form" "$(cut -d'|' -f1 <<<"$p")|$(cut -d'|' -f5 <<<"$p")"
        assert_eq "NuGet casing: no artifact row for version ${badv}" "" "$(_fu_field "nuget:${id}:${badv}" '.id // empty')"
    done
    local bad
    for bad in "${id}.nuspec" "${id}.${ver}.snupkg" "${id}.8.0.1.nupkg"; do
        p=$(_fu_probe "$A" GET "${fc}/${id}/${ver}/${bad}")
        assert_eq "NuGet casing: flat-container file ${bad} returns 404 (only the .nupkg)" \
            "404|only {id}.{version}.nupkg is served from the flat container" "$(cut -d'|' -f1 <<<"$p")|$(cut -d'|' -f5 <<<"$p")"
    done
    code=$(_fu_code "$A" "${fc}/${id}/${ver}+build/${id}.${ver}+build.nupkg")
    if [ "$code" = "400" ] || [ "$code" = "404" ]; then
        log_pass "NuGet casing: a +metadata version is refused (HTTP ${code})"
    else
        log_fail "NuGet casing: a +metadata version returned HTTP ${code}, expected 400/404"
    fi

    work=$(mktemp -d)
    code=$(_fu_fetch "$A" "$u_mixed" "${work}/n1")
    if ! _fu_first_fetch_ok "NuGet casing: ${id_mixed} ${ver}" "$code"; then
        rm -rf "$work"
        _fu_nuget_registration_casing "$A" "$B" "$pa" "$pb"
        return 0
    fi
    sha=$(_fu_sha_file "${work}/n1")
    assert_eq "NuGet casing: mixed-case request stored under the canonical id ${cid}" "$cid" "$(_fu_field "$cid" '.id // empty')"
    assert_eq "NuGet casing: no row under the mixed-case id" "" "$(_fu_field "nuget:${id_mixed}:${ver}" '.id // empty')"
    assert_eq "NuGet casing: canonical row records the served sha256" "$sha" "$(_fu_field "$cid" '.sha256 // empty')"
    local h
    h=$(_fu_log_hits "nuget: serving from cache" "$cid")
    assert_eq "NuGet casing: lower-case request returns 200" "200" "$(_fu_fetch "$B" "$u_lower" "${work}/n2")"
    assert_eq "NuGet casing: upper-case id + .NUPKG request returns 200" "200" "$(_fu_fetch "$A" "$u_upper" "${work}/n3")"
    assert_eq "NuGet casing: lower-case request has the same bytes" "$sha" "$(_fu_sha_file "${work}/n2")"
    assert_eq "NuGet casing: upper-case request has the same bytes" "$sha" "$(_fu_sha_file "${work}/n3")"
    _fu_assert_cache_hit "NuGet casing: another casing is a cache hit of the same entry" "$h" "nuget: serving from cache" "$cid"

    # Hard quarantine of the one canonical artifact blocks every casing.
    assert_eq "NuGet casing: quarantine through the mixed-case id returns 404 (no such artifact)" "404" \
        "$(_fu_api_quarantine "nuget:${id_mixed}:${ver}" "" | cut -d'|' -f1)"
    assert_eq "NuGet casing: hard quarantine of ${cid} returns 200" "200" "$(_fu_api_quarantine "$cid" "" | cut -d'|' -f1)"
    local u who
    for u in "$u_mixed" "$u_lower" "$u_upper"; do
        for who in A B; do
            local lbl="$A"
            [ "$who" = "B" ] && lbl="$B"
            e2e_assert_blocked "NuGet casing: quarantine blocks ${who} on ${u#"${fc}"/}" "$(e2e_gate_outcome "$lbl" GET "$u")"
        done
    done
    assert_eq "NuGet casing: delete of the quarantined package returns 200" "200" "$(_fu_api_delete "$cid")"
    assert_eq "NuGet casing: served again after delete + fresh scan" "200" "$(_fu_code "$B" "$u_lower")"

    # Soft verdict + an ALLOW typed in mixed case: every casing for A, none for B.
    if [ -z "$pa" ]; then
        log_skip "NuGet casing: project soft-verdict case needs proxy auth"
    elif ! db_available; then
        log_skip "NuGet casing: project soft-verdict case needs PostgreSQL to seed the verdict"
    elif ! _fu_seed "$cid" QUARANTINED "soft quarantine: e2e followup nuget"; then
        log_fail "NuGet casing: cannot seed the soft verdict on ${cid}"
    else
        local oid
        oid=$(e2e_create_override "$pa" nuget "$id_mixed" allow version "$ver")
        if [ -z "$oid" ]; then
            log_fail "NuGet casing: ALLOW override (mixed-case name) for A failed"
        else
            assert_eq "NuGet casing: the mixed-case override is stored lower-case" "$id" \
                "$(_fu_override_names "$pa" | grep -xiF "$id" | head -n1 || true)"
            for u in "$u_mixed" "$u_lower" "$u_upper"; do
                assert_eq "NuGet casing: A with ALLOW served on ${u#"${fc}"/}" "200" "$(_fu_code "$A" "$u")"
                e2e_assert_blocked "NuGet casing: B blocked on ${u#"${fc}"/}" "$(e2e_gate_outcome "$B" GET "$u")"
            done
            assert_eq "NuGet casing: shared status keeps the soft verdict" "QUARANTINED|soft quarantine: e2e followup nuget" "$(_fu_status "$cid")"
            assert_eq "NuGet casing: revoke A's ALLOW returns 200" "200" "$(e2e_revoke_override "$oid")"
        fi
        _fu_reset_clean "$cid"
    fi

    rm -rf "$work"
    _fu_nuget_registration_casing "$A" "$B" "$pa" "$pb"
    return 0
}

# _fu_nuget_registration_casing A B pa pb — every casing of a
# typosquat id hits one synthetic row; an ALLOW in A (typed in another
# casing) passes A on every casing and leaves B blocked. Called by
# test_followup_nuget_casing.
_fu_nuget_registration_casing() {
    local A="$1" B="$2" pa="$3" pb="$4"
    local reg="${E2E_NUGET_URL}/v3/registration" tid="newtonsoft.jsox"
    local syn="nuget:${tid}:*" c
    for c in "Newtonsoft.Jsox" "NEWTONSOFT.JSOX" "newtonsoft.jsox"; do
        e2e_assert_blocked "NuGet registration casing: typosquat ${c} blocked for B" "$(e2e_gate_outcome "$B" GET "${reg}/${c}/index.json")"
    done
    assert_eq "NuGet registration casing: one synthetic row under the canonical id" "$syn" "$(_fu_field "$syn" '.id // empty')"
    assert_eq "NuGet registration casing: no synthetic row under a mixed-case id" "|" \
        "$(_fu_field "nuget:Newtonsoft.Jsox:*" '.id // empty')|$(_fu_field "nuget:NEWTONSOFT.JSOX:*" '.id // empty')"
    if [ -z "$pa" ]; then
        log_skip "NuGet registration casing: project ALLOW case needs proxy auth"
    else
        local oid
        oid=$(e2e_create_override "$pa" nuget "NEWTONSOFT.JSOX" allow)
        if [ -z "$oid" ]; then
            log_fail "NuGet registration casing: ALLOW override for A failed"
        else
            for c in "Newtonsoft.Jsox" "NEWTONSOFT.JSOX" "newtonsoft.jsox"; do
                e2e_assert_passed "NuGet registration casing: A with ALLOW passes on ${c}" "$(e2e_gate_outcome "$A" GET "${reg}/${c}/index.json")"
                e2e_assert_blocked "NuGet registration casing: B blocked on ${c} while A holds an ALLOW" "$(e2e_gate_outcome "$B" GET "${reg}/${c}/index.json")"
            done
            assert_eq "NuGet registration casing: B has no override for ${tid}" "" \
                "$(_fu_override_names "$pb" | grep -xiF "$tid" || true)"
            assert_eq "NuGet registration casing: revoke A's ALLOW returns 200" "200" "$(e2e_revoke_override "$oid")"
        fi
    fi

    # A real id in two casings: one upstream document, identical answers.
    # api.nuget.org serves registrations only under its advertised hive, not at
    # /v3/registration/, so this uses the private-index feed (mycompany.*),
    # whose static fixture exists only under the lower-case id: the mixed-case
    # request is 200 only if the gate canonicalises the upstream path (#406).
    local b1 b2 c1 c2
    b1=$(mktemp)
    b2=$(mktemp)
    c1=$(_fu_fetch "$A" "${reg}/MyCompany.NuGet.Lib/index.json" "$b1")
    c2=$(_fu_fetch "$A" "${reg}/mycompany.nuget.lib/index.json" "$b2")
    if [ "$c2" != "200" ]; then
        log_fail "NuGet registration casing: private-index registration returned HTTP ${c2}"
    else
        assert_eq "NuGet registration casing: both casings answer alike" "$c2" "$c1"
        assert_eq "NuGet registration casing: both casings get the same document" "$(_fu_sha_file "$b2")" "$(_fu_sha_file "$b1")"
    fi
    rm -f "$b1" "$b2"
    return 0
}

# ---------------------------------------------------------------------------
# 4. Go module paths with uppercase letters and +incompatible (#413)
# ---------------------------------------------------------------------------
# key|escaped module path|module path|version
_fu_gomod_cases() {
    cat <<'EOF'
azure|github.com/!azure/go-autorest|github.com/Azure/go-autorest|v14.2.0+incompatible
semver|github.com/!masterminds/semver|github.com/Masterminds/semver|v1.5.0
EOF
}

test_followup_gomod_case_paths() {
    log_section "Follow-up #413: Go modules with uppercase paths and +incompatible are cached"
    local A="" B="" la="" pa="" lb="" pb=""
    if _fu_auth_on; then
        read -r la pa lb pb <<<"$(_fu_projects fu-go)" || true
        if [ -z "$pb" ]; then
            log_fail "Go case paths: cannot create projects A/B"
            return 0
        fi
        A="$la"
        B="$lb"
        log_info "Go case paths: A=${la} (${pa}) B=${lb} (${pb})"
    fi
    local work key esc mod ver zip gid code sha h scans0 cached0
    work=$(mktemp -d)
    while IFS='|' read -r key esc mod ver; do
        [ -z "$key" ] && continue
        zip="${E2E_GOMOD_URL}/${esc}/@v/${ver}.zip"
        gid="go:${mod}:${ver}"
        code=$(_fu_fetch "$A" "$zip" "${work}/${key}1")
        if ! _fu_first_fetch_ok "Go case paths: ${mod}@${ver} .zip" "$code"; then
            continue
        fi
        assert_eq "Go case paths: ${mod}@${ver} .info relayed for the escaped path" "200" \
            "$(_fu_code "$A" "${E2E_GOMOD_URL}/${esc}/@v/${ver}.info")"
        sha=$(_fu_sha_file "${work}/${key}1")
        assert_eq "Go case paths: ${gid} stored with its exact (decoded) module path" "$gid" "$(_fu_field "$gid" '.id // empty')"
        assert_eq "Go case paths: ${gid} records the served sha256" "$sha" "$(_fu_field "$gid" '.sha256 // empty')"
        scans0=$(_fu_field "$gid" '.scan_results | length')
        cached0=$(_fu_field "$gid" '.cached_at // empty')
        h=$(_fu_log_hits "gomod: serving from cache" "$gid")

        # Before #413 the local backend refused '/', '+' and uppercase in an
        # ID segment, so every request re-downloaded and re-scanned.
        assert_eq "Go case paths: ${mod}@${ver} second fetch returns 200" "200" "$(_fu_fetch "$B" "$zip" "${work}/${key}2")"
        assert_eq "Go case paths: ${mod}@${ver} third fetch returns 200" "200" "$(_fu_fetch "$A" "$zip" "${work}/${key}3")"
        assert_eq "Go case paths: ${mod}@${ver} second fetch has the same bytes" "$sha" "$(_fu_sha_file "${work}/${key}2")"
        assert_eq "Go case paths: ${mod}@${ver} third fetch has the same bytes" "$sha" "$(_fu_sha_file "${work}/${key}3")"
        _fu_assert_cache_hit "Go case paths: ${mod}@${ver} repeat fetch is a cache hit" "$h" "gomod: serving from cache" "$gid"
        assert_eq "Go case paths: ${mod}@${ver} not re-scanned on the repeat fetches" "$scans0" "$(_fu_field "$gid" '.scan_results | length')"
        assert_eq "Go case paths: ${mod}@${ver} not re-cached on the repeat fetches" "$cached0" "$(_fu_field "$gid" '.cached_at // empty')"
    done < <(_fu_gomod_cases)

    # Project isolation on a mixed-case module path: Go paths are
    # case-sensitive, so an override typed in another case matches nothing.
    gid="go:github.com/Azure/go-autorest:v14.2.0+incompatible"
    zip="${E2E_GOMOD_URL}/github.com/!azure/go-autorest/@v/v14.2.0+incompatible.zip"
    if [ -z "$pa" ]; then
        log_skip "Go case paths: project soft-verdict case needs proxy auth"
    elif ! db_available; then
        log_skip "Go case paths: project soft-verdict case needs PostgreSQL to seed the verdict"
    elif [ -z "$(_fu_field "$gid" '.id // empty')" ]; then
        log_skip "Go case paths: ${gid} was not fetched"
    elif ! _fu_seed "$gid" QUARANTINED "soft quarantine: e2e followup gomod"; then
        log_fail "Go case paths: cannot seed the soft verdict on ${gid}"
    else
        e2e_assert_blocked "Go case paths: soft verdict blocks B (403)" "$(e2e_gate_outcome "$B" GET "$zip")"
        local oa ob
        oa=$(e2e_create_override "$pa" go "github.com/Azure/go-autorest" allow version "v14.2.0+incompatible")
        ob=$(e2e_create_override "$pb" go "github.com/azure/go-autorest" allow version "v14.2.0+incompatible")
        if [ -z "$oa" ] || [ -z "$ob" ]; then
            log_fail "Go case paths: ALLOW overrides for A/B failed (A='${oa}' B='${ob}')"
        else
            assert_eq "Go case paths: A with an exact-case ALLOW is served from the cache" "200" "$(_fu_code "$A" "$zip")"
            e2e_assert_blocked "Go case paths: B's lower-case ALLOW does not match the module" "$(e2e_gate_outcome "$B" GET "$zip")"
            assert_eq "Go case paths: A is still served after B's block" "200" "$(_fu_code "$A" "$zip")"
        fi
        [ -n "$oa" ] && e2e_revoke_override "$oa" >/dev/null
        [ -n "$ob" ] && e2e_revoke_override "$ob" >/dev/null
        _fu_reset_clean "$gid"
        assert_eq "Go case paths: B is served once the verdict is CLEAN again" "200" "$(_fu_code "$B" "$zip")"
    fi
    rm -rf "$work"
    return 0
}

# ---------------------------------------------------------------------------
# 5. Docker push: repository-scoped blobs, no upstream fall-through (#414)
# ---------------------------------------------------------------------------
test_followup_docker_push_scope() {
    log_section "Follow-up #414: pushed blobs are repository-scoped; internal repos never fall through"
    local run repo_a repo_b
    run=$(_fu_run_id)
    repo_a="${run}/scope-a"
    repo_b="${run}/scope-b"
    local img cfg layer man cd ld md code
    img=$(_fu_image "${run}-scope-a")
    IFS='|' read -r cfg layer man cd ld md <<<"$img" || true

    code=$(_fu_push_blob "$repo_a" "$cd" "$cfg")
    if ! _fu_push_ok "Docker push scope: config upload to A" "$code"; then
        return 0
    fi
    assert_eq "Docker push scope: layer upload to A accepted" "201" "$(_fu_push_blob "$repo_a" "$ld" "$layer")"
    assert_eq "Docker push scope: blob HEAD in the uploading repository returns 200" "200" \
        "$(_fu_head_code "" "${E2E_DOCKER_URL}/v2/${repo_a}/blobs/${ld}")"
    assert_eq "Docker push scope: blob HEAD on a repository that does not exist returns 404" "404" \
        "$(_fu_head_code "" "${E2E_DOCKER_URL}/v2/${repo_b}/blobs/${ld}")"

    # B becomes a known internal repository with content of its own.
    local other_layer="shieldoo-followup-other-${run}"
    local od
    od="sha256:$(_fu_sha_str "$other_layer")"
    assert_eq "Docker push scope: unrelated upload to B accepted" "201" "$(_fu_push_blob "$repo_b" "$od" "$other_layer")"
    assert_eq "Docker push scope: B's HEAD for A's layer returns 404 (no cross-repo oracle)" "404" \
        "$(_fu_head_code "" "${E2E_DOCKER_URL}/v2/${repo_b}/blobs/${ld}")"
    assert_eq "Docker push scope: B's GET for A's layer returns 404" "404" \
        "$(_fu_code "" "${E2E_DOCKER_URL}/v2/${repo_b}/blobs/${ld}")"
    local mb
    mb=$(mktemp)
    code=$(_fu_curl "" -o "$mb" -w '%{http_code}' -X PUT -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        --data-binary "$man" "${E2E_DOCKER_URL}/v2/${repo_b}/manifests/v1") || true
    assert_eq "Docker push scope: B's manifest referencing A's blobs is rejected MANIFEST_BLOB_UNKNOWN" "400|MANIFEST_BLOB_UNKNOWN" \
        "${code}|$(jq -r '.errors[0].code // empty' <"$mb" 2>/dev/null || true)"
    rm -f "$mb"

    # Upload sessions are bound to the repository that opened them.
    local extra="shieldoo-followup-session-${run}" ed loc uuid
    ed="sha256:$(_fu_sha_str "$extra")"
    loc=$(_fu_curl "" -D - -o /dev/null -X POST "${E2E_DOCKER_URL}/v2/${repo_a}/blobs/uploads/" \
        | grep -i '^Location:' | tr -d '\r' | awk '{print $2}') || true
    uuid="${loc##*/}"
    if [ -z "$uuid" ]; then
        log_fail "Docker push scope: no upload session opened on A"
    else
        assert_eq "Docker push scope: completing A's session under B's URL returns 404" "404" \
            "$(_fu_curl "" -o /dev/null -w '%{http_code}' -X PUT --data-binary "$extra" \
                "${E2E_DOCKER_URL}/v2/${repo_b}/blobs/uploads/${uuid}?digest=${ed}" || true)"
        assert_eq "Docker push scope: B's HEAD does not see the session's blob" "404" \
            "$(_fu_head_code "" "${E2E_DOCKER_URL}/v2/${repo_b}/blobs/${ed}")"
        assert_eq "Docker push scope: A's session still completes under A's URL" "201" \
            "$(_fu_curl "" -o /dev/null -w '%{http_code}' -X PUT --data-binary "$extra" \
                "${E2E_DOCKER_URL}/v2/${repo_a}/blobs/uploads/${uuid}?digest=${ed}" || true)"
    fi

    # A manifest PUT by digest must carry exactly that content.
    code=$(_fu_curl "" -o /dev/null -w '%{http_code}' -X PUT -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        --data-binary "$man" "${E2E_DOCKER_URL}/v2/${repo_a}/manifests/sha256:$(printf '%064d' 0)") || true
    assert_eq "Docker push scope: manifest PUT under a foreign digest returns 400" "400" "$code"

    code=$(_fu_curl "" -o /dev/null -w '%{http_code}' -X PUT -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        --data-binary "$man" "${E2E_DOCKER_URL}/v2/${repo_a}/manifests/v1") || true
    if ! _fu_push_ok "Docker push scope: manifest PUT to A" "$code"; then
        return 0
    fi
    local m
    m=$(_fu_manifest "" GET "$repo_a" v1)
    assert_eq "Docker push scope: A's manifest served with its digest" "200|${md}" "$(cut -d'|' -f1-2 <<<"$m")"
    assert_eq "Docker push scope: A's layer served from A" "200" "$(_fu_code "" "${E2E_DOCKER_URL}/v2/${repo_a}/blobs/${ld}")"
    assert_eq "Docker push scope: A's layer still 404 from B after A's manifest" "404" \
        "$(_fu_code "" "${E2E_DOCKER_URL}/v2/${repo_b}/blobs/${ld}")"
    # Uploading the same bytes to B is the legitimate way to share them.
    assert_eq "Docker push scope: B uploads the same layer itself" "201" "$(_fu_push_blob "$repo_b" "$ld" "$layer")"
    assert_eq "Docker push scope: B's HEAD for its own upload returns 200" "200" \
        "$(_fu_head_code "" "${E2E_DOCKER_URL}/v2/${repo_b}/blobs/${ld}")"

    # A known internal repository answers unknown references itself.
    m=$(_fu_manifest "" GET "$repo_a" never-pushed)
    assert_eq "Docker push scope: unknown tag on a known internal repo returns 404 MANIFEST_UNKNOWN" "404|MANIFEST_UNKNOWN" \
        "$(cut -d'|' -f1 <<<"$m")|$(cut -d'|' -f3 <<<"$m")"

    # #421: a name a client resolves to a Docker Hub official image is never a
    # push target, so a push can never shadow the official image.
    local hw="library/hello-world" n
    for n in "$hw" "Library/hello-world" "hello-world" "docker.io/${hw}" "index.docker.io/${hw}"; do
        assert_eq "Docker push scope: blob upload to ${n} is refused 403 DENIED" "403|DENIED" "$(_fu_push_denied "$n")"
    done
    local mb2
    mb2=$(mktemp)
    code=$(_fu_curl "" -o "$mb2" -w '%{http_code}' -X PUT -H "Content-Type: application/vnd.oci.image.manifest.v1+json" \
        --data-binary "$man" "${E2E_DOCKER_URL}/v2/${hw}/manifests/fu-${run}") || true
    assert_eq "Docker push scope: manifest PUT to ${hw} is refused 403 DENIED" "403|DENIED" \
        "${code}|$(jq -r '.errors[0].code // empty' <"$mb2" 2>/dev/null || true)"
    rm -f "$mb2"
    # Never answered by the internal store (not even a row left by an older
    # gate): HEAD ${hw}:latest is Docker Hub's image.
    code=$(_fu_manifest "" HEAD "$hw" latest | cut -d'|' -f1)
    case "$code" in
        000|429|502|504) log_skip "Docker push scope: HEAD ${hw}:latest returned ${code} (Docker Hub unreachable or rate-limited)" ;;
        *) assert_eq "Docker push scope: HEAD ${hw}:latest is Docker Hub's image (200)" "200" "$code" ;;
    esac

    # Fall-through: a pushed internal repository whose name also exists on
    # Docker Hub (docker/getting-started has a v2/OCI 'latest' upstream) answers
    # every reference itself, so a 200 for 'latest' would be a fall-through.
    # Precondition: before the push, HEAD latest MUST be 200 from Docker Hub,
    # otherwise the 404 assertions below would pass vacuously. Pushing here
    # shadows docker/getting-started for the rest of the pass (documented
    # org-namespace overlap); no other suite pulls it.
    local fw="docker/getting-started" fwtag="fu-${run}" pr up
    up=$(_fu_manifest "" HEAD "$fw" latest | cut -d'|' -f1)
    case "$up" in
        200) : ;;
        000|429|502|504)
            log_skip "Docker push scope: HEAD ${fw}:latest before the push returned ${up} (Docker Hub unreachable or rate-limited); fall-through case skipped"
            return 0 ;;
        *)
            log_fail "Docker push scope: HEAD ${fw}:latest before the push returned ${up}, expected 200 from Docker Hub (precondition of the fall-through check)"
            return 0 ;;
    esac
    pr=$(_fu_push_image "$fw" "$fwtag" "${run}-getting-started")
    if ! _fu_push_ok "Docker push scope: push to ${fw}" "${pr%% *}"; then
        return 0
    fi
    m=$(_fu_manifest "" GET "$fw" "$fwtag")
    assert_eq "Docker push scope: the pushed ${fw}:${fwtag} is served" "200" "${m%%|*}"
    m=$(_fu_manifest "" GET "$fw" latest)
    assert_eq "Docker push scope: ${fw}:latest is 404 MANIFEST_UNKNOWN, not Docker Hub's image" "404|MANIFEST_UNKNOWN" \
        "$(cut -d'|' -f1 <<<"$m")|$(cut -d'|' -f3 <<<"$m")"
    assert_eq "Docker push scope: HEAD ${fw}:latest is 404, not Docker Hub's image" "404" \
        "$(_fu_manifest "" HEAD "$fw" latest | cut -d'|' -f1)"
    m=$(_fu_manifest "" GET "$fw" "sha256:$(printf '%064d' 0 | tr 0 a)")
    assert_eq "Docker push scope: an unknown digest on ${fw} is 404" "404" "${m%%|*}"
    assert_eq "Docker push scope: an unknown blob on ${fw} is 404" "404" \
        "$(_fu_code "" "${E2E_DOCKER_URL}/v2/${fw}/blobs/sha256:$(printf '%064d' 0 | tr 0 b)")"
    return 0
}

# ---------------------------------------------------------------------------
# 6. Docker artifact IDs: team_a/app vs team/a_app, tag move (#414 #415 #416)
# ---------------------------------------------------------------------------
test_followup_docker_push_ids() {
    log_section "Follow-up #414/#415/#416: injective Docker artifact IDs, tag move"
    local run r1 r2
    run=$(_fu_run_id)
    r1="${run}_a/app"
    r2="${run}/a_app"
    local s1 s2 id1 id2
    s1="_push_$(_fu_docker_escape "$r1")"
    s2="_push_$(_fu_docker_escape "$r2")"
    id1="docker:${s1}:v1"
    id2="docker:${s2}:v1"
    local A="" B="" la="" pa="" lb="" pb=""
    if _fu_auth_on; then
        read -r la pa lb pb <<<"$(_fu_projects fu-dk)" || true
        if [ -z "$pb" ]; then
            log_fail "Docker IDs: cannot create projects A/B"
            return 0
        fi
        A="$la"
        B="$lb"
        log_info "Docker IDs: A=${la} (${pa}) B=${lb} (${pb})"
    fi

    # Pure ID contract (no gate call): the legacy scheme mapped both to one name.
    if [ "$s1" != "$s2" ] && [ "_internal_${r1//\//_}" = "_internal_${r2//\//_}" ]; then
        log_pass "Docker IDs: ${r1} and ${r2} share a legacy name but get distinct _push_ names (${s1} / ${s2})"
    else
        log_fail "Docker IDs: unexpected names ${s1} / ${s2}"
    fi
    assert_eq "Docker IDs: upstream safe name of docker.io/team_a/app" "_pull_docker.io_steam_ua_sapp" \
        "_pull_$(_fu_docker_escape "docker.io/team_a/app")"

    local p1 p2 c1 c2 md1 md2 ld1 ld2 x
    p1=$(_fu_push_image "$r1" v1 "${run}-r1")
    p2=$(_fu_push_image "$r2" v1 "${run}-r2")
    read -r c1 md1 x ld1 <<<"$p1" || true
    read -r c2 md2 x ld2 <<<"$p2" || true
    if ! _fu_push_ok "Docker IDs: push to ${r1}" "$c1" || ! _fu_push_ok "Docker IDs: push to ${r2}" "$c2"; then
        return 0
    fi
    assert_eq "Docker IDs: ${r1} stored as ${id1}" "$id1" "$(_fu_field "$id1" '.id // empty')"
    assert_eq "Docker IDs: ${r2} stored as ${id2}" "$id2" "$(_fu_field "$id2" '.id // empty')"
    assert_eq "Docker IDs: row names are the safe names" "${s1}|${s2}" \
        "$(_fu_field "$id1" '.name // empty')|$(_fu_field "$id2" '.name // empty')"
    assert_eq "Docker IDs: no row under the legacy colliding id" "" \
        "$(_fu_field "docker:_internal_${r1//\//_}:v1" '.id // empty')"
    local m1 m2
    m1=$(_fu_manifest "$A" GET "$r1" v1)
    m2=$(_fu_manifest "$A" GET "$r2" v1)
    assert_eq "Docker IDs: ${r1}:v1 serves its own manifest" "200|${md1}" "$(cut -d'|' -f1-2 <<<"$m1")"
    assert_eq "Docker IDs: ${r2}:v1 serves its own manifest" "200|${md2}" "$(cut -d'|' -f1-2 <<<"$m2")"

    # Override API: only canonical safe names (dac1908).
    local pid_any="$pa" ocode
    [ -z "$pid_any" ] && pid_any=$(e2e_project_id default) || true
    if [ -z "$pid_any" ]; then
        log_skip "Docker IDs: no project for the override-name checks"
    else
        for x in "_internal_${r1//\//_}" "$r1" "docker.io/library/nginx"; do
            ocode=$(admin_curl -s -o /dev/null -w '%{http_code}' -X POST "${E2E_ADMIN_URL}/api/v1/overrides" \
                -H "Content-Type: application/json" \
                -d "$(jq -n --argjson p "$pid_any" --arg n "$x" '{project_id:$p, ecosystem:"docker", name:$n, version:"", scope:"package", kind:"deny", reason:"e2e followup docker"}')") || true
            assert_eq "Docker IDs: override on the non-canonical name '${x}' is refused (400)" "400" "$ocode"
        done
    fi

    # Hard quarantine of one repository never touches the other.
    assert_eq "Docker IDs: hard quarantine of ${id1} returns 200" "200" "$(_fu_api_quarantine "$id1" "" | cut -d'|' -f1)"
    e2e_assert_blocked "Docker IDs: ${r1}:v1 GET blocked" "$(e2e_gate_outcome "$A" GET "${E2E_DOCKER_URL}/v2/${r1}/manifests/v1")"
    e2e_assert_blocked "Docker IDs: ${r1}:v1 HEAD blocked" "$(e2e_gate_outcome "$B" HEAD "${E2E_DOCKER_URL}/v2/${r1}/manifests/v1")"
    m2=$(_fu_manifest "$B" GET "$r2" v1)
    assert_eq "Docker IDs: ${r2}:v1 still served with its digest" "200|${md2}" "$(cut -d'|' -f1-2 <<<"$m2")"
    assert_eq "Docker IDs: ${r2}:v1 HEAD still 200" "200" "$(_fu_manifest "$A" HEAD "$r2" v1 | cut -d'|' -f1)"
    assert_eq "Docker IDs: ${id2} status untouched by the other repo's quarantine" "CLEAN" "$(_fu_status "$id2" | cut -d'|' -f1)"
    assert_eq "Docker IDs: the quarantined repo's layer is not servable" "404" \
        "$(_fu_code "$A" "${E2E_DOCKER_URL}/v2/${r1}/blobs/${ld1}")"
    assert_eq "Docker IDs: the other repo's layer is servable" "200" \
        "$(_fu_code "$A" "${E2E_DOCKER_URL}/v2/${r2}/blobs/${ld2}")"

    # Soft verdict on r2 + ALLOW in A: A only; the r1 quarantine stays.
    if [ -z "$pa" ]; then
        log_skip "Docker IDs: project soft-verdict case needs proxy auth"
    elif ! db_available; then
        log_skip "Docker IDs: project soft-verdict case needs PostgreSQL to seed the verdict"
    elif ! _fu_seed "$id2" QUARANTINED "soft quarantine: e2e followup docker"; then
        log_fail "Docker IDs: cannot seed the soft verdict on ${id2}"
    else
        e2e_assert_blocked "Docker IDs: soft verdict on ${r2} blocks B" "$(e2e_gate_outcome "$B" GET "${E2E_DOCKER_URL}/v2/${r2}/manifests/v1")"
        local oid
        oid=$(e2e_create_override "$pa" docker "$s2" allow)
        if [ -z "$oid" ]; then
            log_fail "Docker IDs: ALLOW on ${s2} for A failed"
        else
            assert_eq "Docker IDs: A with ALLOW gets ${r2}:v1" "200|${md2}" "$(_fu_manifest "$A" GET "$r2" v1 | cut -d'|' -f1-2)"
            e2e_assert_blocked "Docker IDs: B stays blocked on ${r2}:v1" "$(e2e_gate_outcome "$B" GET "${E2E_DOCKER_URL}/v2/${r2}/manifests/v1")"
            e2e_assert_blocked "Docker IDs: A's ALLOW on ${s2} does not lift ${r1}" "$(e2e_gate_outcome "$A" GET "${E2E_DOCKER_URL}/v2/${r1}/manifests/v1")"
            assert_eq "Docker IDs: B has no override for ${s2}" "" "$(_fu_override_names "$pb" | grep -xF "$s2" || true)"
            assert_eq "Docker IDs: revoke A's ALLOW returns 200" "200" "$(e2e_revoke_override "$oid")"
        fi
        _fu_reset_clean "$id2"
    fi

    # Tag move: the new manifest is served, CLEAN, old layers are gone.
    local r3="${run}/tagmove" pa3 pb3 c3 c4 md3 md4 ld3 ld4 id3
    id3="docker:_push_$(_fu_docker_escape "$r3"):t"
    pa3=$(_fu_push_image "$r3" t "${run}-t1")
    read -r c3 md3 x ld3 <<<"$pa3" || true
    if [ "$c3" != "201" ]; then
        log_skip "Docker IDs: tag-move first push returned ${c3}"
        return 0
    fi
    assert_eq "Docker IDs: tag t serves the first image" "200|${md3}" "$(_fu_manifest "$A" GET "$r3" t | cut -d'|' -f1-2)"
    pb3=$(_fu_push_image "$r3" t "${run}-t2")
    read -r c4 md4 x ld4 <<<"$pb3" || true
    assert_eq "Docker IDs: re-push of tag t with a new image returns 201" "201" "$c4"
    assert_eq "Docker IDs: tag t now serves the second image" "200|${md4}" "$(_fu_manifest "$A" GET "$r3" t | cut -d'|' -f1-2)"
    assert_eq "Docker IDs: HEAD of tag t reports the second image" "200|${md4}" "$(_fu_manifest "$B" HEAD "$r3" t | cut -d'|' -f1-2)"
    local st3
    st3=$(_fu_status "$id3")
    assert_eq "Docker IDs: the moved tag is CLEAN (no integrity quarantine)" "CLEAN" "${st3%%|*}"
    assert_eq "Docker IDs: the moved tag's row records the new manifest" "${md4#sha256:}" "$(_fu_field "$id3" '.sha256 // empty')"
    assert_eq "Docker IDs: the old image's layer is no longer servable" "404" \
        "$(_fu_code "$A" "${E2E_DOCKER_URL}/v2/${r3}/blobs/${ld3}")"
    assert_eq "Docker IDs: the new image's layer is servable" "200" \
        "$(_fu_code "$A" "${E2E_DOCKER_URL}/v2/${r3}/blobs/${ld4}")"
    return 0
}

# ---------------------------------------------------------------------------
# 7. 503 + Retry-After only for a scan-pending cached row (#395)
# ---------------------------------------------------------------------------
_FU_SCAN_UNAVAILABLE="scan pending: required scanner unavailable"

# _fu_pending_probe label method url artifact_id → probe of a request made
# right after seeding the scan-unavailable PENDING_SCAN row. The rescan
# scheduler (5 s) rescans PENDING_SCAN rows that are in the cache, so a
# request that raced a rescan (served 200, status no longer pending) is
# retried with a fresh seed.
_fu_pending_probe() {
    local label="$1" method="$2" url="$3" id="$4" p try
    shift 4
    for try in 1 2 3; do
        if ! _fu_seed "$id" PENDING_SCAN "$_FU_SCAN_UNAVAILABLE"; then
            echo "seed-failed||||"
            return 0
        fi
        p=$(_fu_probe "$label" "$method" "$url" "$@")
        if [ "${p%%|*}" = "503" ] || [ "$(_fu_status "$id" | cut -d'|' -f1)" = "PENDING_SCAN" ]; then
            break
        fi
        log_info "scan-pending probe raced a rescan of ${id} (try ${try}), seeding again"
    done
    echo "$p"
}

# _fu_assert_pending desc probe — 503, a positive integer Retry-After and the
# scanner-unavailable body (body checks skipped for HEAD).
_fu_assert_pending() {
    local desc="$1" p="$2" code ra err
    code=$(cut -d'|' -f1 <<<"$p")
    ra=$(cut -d'|' -f2 <<<"$p")
    err=$(cut -d'|' -f3 <<<"$p")
    if [ "$code" = "503" ] && [[ "$ra" =~ ^[1-9][0-9]*$ ]]; then
        log_pass "${desc} (503, Retry-After ${ra})"
    else
        log_fail "${desc}: expected 503 + Retry-After, got HTTP ${code} Retry-After '${ra}'"
    fi
    if [ -n "$err" ]; then
        assert_eq "${desc}: body says scanner unavailable" "scanner unavailable|${_FU_SCAN_UNAVAILABLE}" \
            "${err}|$(cut -d'|' -f5 <<<"$p")"
    fi
}

# _fu_assert_refused_no_retry desc probe expected_code
_fu_assert_refused_no_retry() {
    local desc="$1" p="$2" want="$3" code ra
    code=$(cut -d'|' -f1 <<<"$p")
    ra=$(cut -d'|' -f2 <<<"$p")
    if [ "$code" = "$want" ] && [ -z "$ra" ]; then
        log_pass "${desc} (${code}, no Retry-After)"
    else
        log_fail "${desc}: expected ${want} without Retry-After, got HTTP ${code} Retry-After '${ra}'"
    fi
}

test_followup_scan_pending_503() {
    log_section "Follow-up #395: 503 + Retry-After only for a scan-pending cached row"
    if ! db_available; then
        log_skip "Scan pending 503: needs PostgreSQL to seed PENDING_SCAN rows"
        return 0
    fi
    local A="" B="" la="" pa="" lb="" pb=""
    if _fu_auth_on; then
        read -r la pa lb pb <<<"$(_fu_projects fu-503)" || true
        if [ -z "$pb" ]; then
            log_fail "Scan pending 503: cannot create projects A/B"
            return 0
        fi
        A="$la"
        B="$lb"
        log_info "Scan pending 503: A=${la} (${pa}) B=${lb} (${pb})"
    fi
    local p

    # (a) A pushed image: not in the artifact cache, so the rescan scheduler
    #     skips it and the seeded row stays put (deterministic).
    local run repo id pr md
    run=$(_fu_run_id)
    repo="${run}/pending"
    id="docker:_push_$(_fu_docker_escape "$repo"):v1"
    pr=$(_fu_push_image "$repo" v1 "${run}-pending")
    md=$(cut -d' ' -f2 <<<"$pr")
    if [ "${pr%% *}" != "201" ]; then
        log_skip "Scan pending 503: push returned ${pr%% *}; Docker case skipped"
    else
        local murl="${E2E_DOCKER_URL}/v2/${repo}/manifests/v1"
        p=$(_fu_pending_probe "$B" GET "$murl" "$id")
        _fu_assert_pending "Scan pending 503: pushed manifest GET on a scan-pending row" "$p"
        p=$(_fu_probe "$B" HEAD "$murl")
        _fu_assert_pending "Scan pending 503: pushed manifest HEAD on a scan-pending row" "$p"
        assert_gte "Scan pending 503: BLOCKED audit row with reason 'scan pending (cached)'" 1 \
            "$(_fu_audit_reason_count BLOCKED "$id" "scan pending (cached)")"
        if [ -n "$pa" ]; then
            local oa od
            oa=$(e2e_create_override "$pa" docker "_push_$(_fu_docker_escape "$repo")" allow)
            od=$(e2e_create_override "$pb" docker "_push_$(_fu_docker_escape "$repo")" deny)
            if [ -z "$oa" ] || [ -z "$od" ]; then
                log_fail "Scan pending 503: ALLOW in A / DENY in B failed (A='${oa}' B='${od}')"
            else
                assert_eq "Scan pending 503: A with ALLOW is served the pending image" "200|${md}" \
                    "$(_fu_manifest "$A" GET "$repo" v1 | cut -d'|' -f1-2)"
                p=$(_fu_probe "$B" GET "$murl")
                _fu_assert_refused_no_retry "Scan pending 503: B with a DENY gets a block, not a retry" "$p" 403
                local lc
                lc=$(e2e_unique_label fu-503-c)
                if [ -n "$(e2e_project_id "$lc")" ]; then
                    _fu_assert_pending "Scan pending 503: a third project without overrides still gets 503" \
                        "$(_fu_probe "$lc" GET "$murl")"
                fi
            fi
            [ -n "$oa" ] && e2e_revoke_override "$oa" >/dev/null
            [ -n "$od" ] && e2e_revoke_override "$od" >/dev/null
        fi
        if _fu_seed "$id" QUARANTINED "soft quarantine: e2e followup 503"; then
            _fu_assert_refused_no_retry "Scan pending 503: a quarantined pushed manifest GET" "$(_fu_probe "$B" GET "$murl")" 403
            _fu_assert_refused_no_retry "Scan pending 503: a quarantined pushed manifest HEAD" "$(_fu_probe "$B" HEAD "$murl")" 403
        else
            log_fail "Scan pending 503: cannot seed QUARANTINED on ${id}"
        fi
        if _fu_seed "$id" PENDING_SCAN "soft quarantine: e2e followup pending"; then
            _fu_assert_refused_no_retry "Scan pending 503: PENDING_SCAN with another reason is a block" "$(_fu_probe "$B" GET "$murl")" 403
        fi
        if _fu_seed "$id" PENDING_SCAN ""; then
            assert_eq "Scan pending 503: PENDING_SCAN without a reason (rescan of a clean row) is served" "200" \
                "$(_fu_code "$B" "$murl")"
        fi
        _fu_reset_clean "$id"
        assert_eq "Scan pending 503: served again once CLEAN" "200" "$(_fu_code "$B" "$murl")"
    fi

    # (b) A cached Go module: blocks are 403 (never 404/410, on which
    # GOPROXY=gate,direct falls through), scan pending 503.
    local gzip gid code
    gzip="${E2E_GOMOD_URL}/github.com/pkg/errors/@v/v0.9.1.zip"
    gid="go:github.com/pkg/errors:v0.9.1"
    code=$(_fu_code "$A" "$gzip")
    if ! _fu_first_fetch_ok "Scan pending 503: github.com/pkg/errors@v0.9.1" "$code"; then
        :
    else
        p=$(_fu_pending_probe "$B" GET "$gzip" "$gid")
        _fu_assert_pending "Scan pending 503: cached Go module on a scan-pending row" "$p"
        assert_gte "Scan pending 503: Go BLOCKED audit row with reason 'scan pending (cached)'" 1 \
            "$(_fu_audit_reason_count BLOCKED "$gid" "scan pending (cached)")"
        if _fu_seed "$gid" QUARANTINED "soft quarantine: e2e followup 503"; then
            _fu_assert_refused_no_retry "Scan pending 503: a quarantined Go module is 403" "$(_fu_probe "$B" GET "$gzip")" 403
            assert_gte "Scan pending 503: Go BLOCKED audit row with reason 'quarantined (cached)'" 1 \
                "$(_fu_audit_reason_count BLOCKED "$gid" "quarantined (cached)")"
        else
            log_fail "Scan pending 503: cannot seed QUARANTINED on ${gid}"
        fi
        _fu_reset_clean "$gid"
        assert_eq "Scan pending 503: Go module served again once CLEAN" "200" "$(_fu_code "$B" "$gzip")"
    fi

    # (c) Failures that are not a scan-pending row never answer 503 + Retry-After.
    p=$(_fu_probe "$B" GET "${E2E_GOMOD_URL}/github.com/pkg/errors/@v/v0.0.0-20000101000000-000000000000.zip")
    if [ "${p%%|*}" != "503" ] && [ -z "$(cut -d'|' -f2 <<<"$p")" ]; then
        log_pass "Scan pending 503: an upstream miss is not a scan-pending 503 (HTTP ${p%%|*})"
    else
        log_fail "Scan pending 503: an upstream miss answered ${p%%|*} with Retry-After '$(cut -d'|' -f2 <<<"$p")'"
    fi
    p=$(_fu_probe "$B" GET "${E2E_MAVEN_URL}/org/hamcrest/hamcrest-core/0.0.0-fu/hamcrest-core-0.0.0-fu.jar")
    if [ "${p%%|*}" != "503" ] && [ -z "$(cut -d'|' -f2 <<<"$p")" ]; then
        log_pass "Scan pending 503: a Maven miss is not a scan-pending 503 (HTTP ${p%%|*})"
    else
        log_fail "Scan pending 503: a Maven miss answered ${p%%|*} with Retry-After '$(cut -d'|' -f2 <<<"$p")'"
    fi
    return 0
}

test_followup_expired_override() {
    log_section "Follow-up #422: an expired override does not block re-creating it"
    local label pid run body code first second revoked audit
    run=$(_fu_run_id)
    label="fu-exp-${run}"
    pid=$(e2e_project_id "$label")
    if [ -z "$pid" ]; then
        log_fail "Expired override: cannot create project ${label}"
        return 0
    fi
    _fu_exp_post() { # $1 = expires_at (may be empty) → "<code> <id>"
        local out c
        out=$(mktemp)
        c=$(admin_curl -s -o "$out" -w "%{http_code}" -X POST "${E2E_ADMIN_URL}/api/v1/projects/${pid}/overrides" \
            -H "Content-Type: application/json" \
            -d "$(jq -n --arg x "$1" '{ecosystem:"npm", name:"fu-expired-pkg", scope:"package", kind:"deny", reason:"e2e #422"} + (if $x == "" then {} else {expires_at:$x} end)')" || true)
        echo "${c} $(jq -r '.id // empty' <"$out" 2>/dev/null || true)"
        rm -f "$out"
    }
    read -r code _ <<<"$(_fu_exp_post "2020-01-01T00:00:00Z")" || true
    assert_eq "Expired override: an expires_at in the past is refused" "400" "$code"
    # A past expires_at is refused (400), so create one that expires in a few
    # seconds and wait for it to lapse.
    read -r code first <<<"$(_fu_exp_post "$(jq -nr 'now + 3 | floor | todate')")" || true
    assert_eq "Expired override: a short-lived override is created" "201" "$code"
    sleep 5
    read -r code second <<<"$(_fu_exp_post "")" || true
    assert_eq "Expired override: re-creating it on the same key returns 201, not 409" "201" "$code"
    if [ -n "${first:-}" ] && [ -n "${second:-}" ]; then
        body=$(api_get "/api/v1/projects/${pid}/overrides" 2>/dev/null || true)
        revoked=$(jq -r --argjson id "$first" '.items[]? | select(.id == $id) | .revoked' <<<"$body" 2>/dev/null || true)
        assert_eq "Expired override: the expired row is revoked" "true" "$revoked"
        # Page through OVERRIDE_REVOKED rows (newest first) until the row is
        # found: a long run_all writes many of them.
        local page=1 rows n
        audit=0
        while [ "$page" -le 100 ]; do
            body=$(api_get "/api/v1/audit?event_type=OVERRIDE_REVOKED&per_page=200&page=${page}" 2>/dev/null || true)
            rows=$(jq '.data | length' <<<"$body" 2>/dev/null || echo 0)
            n=$(jq --arg m "\"override_id\":${first}," --argjson p "$pid" \
                '[.data[]? | select(.project_id == $p and ((.metadata_json // "") | contains($m)))] | length' <<<"$body" 2>/dev/null || echo 0)
            audit=$((audit + ${n:-0}))
            [ "$audit" -gt 0 ] && break
            [ "${rows:-0}" -lt 200 ] && break
            page=$((page + 1))
        done
        assert_eq "Expired override: one OVERRIDE_REVOKED audit row for the expired row" "1" "$audit"
    fi
    read -r code _ <<<"$(_fu_exp_post "")" || true
    assert_eq "Expired override: an active duplicate still returns 409" "409" "$code"
    [ -n "${second:-}" ] && e2e_revoke_override "$second" >/dev/null
    return 0
}
