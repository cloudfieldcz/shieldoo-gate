#!/usr/bin/env bash
# test_vuln_notifications.sh — per-project e-mail about new CRITICAL findings from the
# scheduled rescan (docs/vuln-notifications.md, issue #403 gap G6).
# Sourced by run_all.sh; defines test_vuln_notifications().
#
# Stack contract (see docs/development/e2e-testing.md, "Vulnerability notifications"):
#   - osv-mock   (fixtures/osv-mock/osv_mock.py) answers packages named sgw-e2e-* from a
#                registry the test arms over HTTP and forwards everything else to
#                api.osv.dev, so other vuln_scan_* suites keep their real OSV data.
#   - mailpit    SMTP catcher; the gate sends to mailpit:1025, the test reads :8025.
#   - the pass that runs this suite sets, on the gate:
#       SGW_VULN_SCAN_SCANNERS_OSV_API_URL=http://osv-mock:8080
#       SGW_VULN_SCAN_NOTIFICATIONS_ENABLED=true
#       SGW_VULN_SCAN_RESCAN_INTERVAL=<short, e.g. 20s>
#     and on the test-runner E2E_VULN_NOTIFY=true + E2E_VULN_NOTIFY_RESCAN_INTERVAL.
#     Every other pass skips the suite.
#
# Scenario (unique names per run):
#   project A: recipients a1, a2   project B: recipient b1   project C: no recipients
#   Each project has one component whose SBOM holds the synthetic PyPI package
#   sgw-e2e-notify-<tok>@1.0.0. The upload scan sees no vulnerability.
#   Phase 1: arm CVE1 (CRITICAL) in the mock, wait two rescan sweeps.
#     A gets one message (to a1+a2 only), B one (to b1 only), C nothing although C's
#     rescan run has new_critical_count = 1. Audit vuln_notification_sent for A and B
#     with project_id, without addresses.
#   Phase 2: ignore CVE2 on B's component, arm CVE1+CVE2, wait two more sweeps.
#     A gets exactly one more message, listing CVE2 and not CVE1 (CVE1 is never mailed
#     twice); B gets nothing (CVE2 ignored, CVE1 already known); C still nothing.
#   Gate log and audit log never contain a recipient address.

VN_MAILPIT_URL="${E2E_MAILPIT_URL:-http://mailpit:8025}"
VN_OSV_MOCK_URL="${E2E_OSV_MOCK_URL:-http://osv-mock:8080}"
VN_GATE_LOG="/var/log/shieldoo-gate/gate.log"

# _vn_interval_secs — the configured rescan interval in seconds (default 20).
_vn_interval_secs() {
    local raw="${E2E_VULN_NOTIFY_RESCAN_INTERVAL:-20s}" n=20
    if [[ "$raw" =~ ^([0-9]+)s?$ ]]; then
        n="${BASH_REMATCH[1]}"
    elif [[ "$raw" =~ ^([0-9]+)m$ ]]; then
        n=$(( BASH_REMATCH[1] * 60 ))
    fi
    if [ "$n" -lt 1 ]; then n=1; fi
    echo "$n"
}

# _vn_upload label component package → "component_id scan_run_id"
# Waits out the global token's scan-upload limit (burst 10, then 1/minute).
_vn_upload() {
    local label="$1" comp="$2" pkg="$3" sbom out code i resp
    sbom=$(jq -cn --arg n "$pkg" '{bomFormat:"CycloneDX", specVersion:"1.5", version:1,
        components:[{type:"library", name:$n, version:"1.0.0", purl:("pkg:pypi/" + $n + "@1.0.0")}]}')
    out=$(mktemp)
    for i in 1 2 3 4; do
        code=$(curl -s -o "$out" -w "%{http_code}" -X POST \
            "${E2E_ADMIN_URL}/api/v1/projects/${label}/components/${comp}/scans" \
            -H "Authorization: Bearer ${SGW_PROXY_TOKEN}" \
            -H "Content-Type: application/vnd.cyclonedx+json" \
            --data-binary "$sbom" || true)
        [ "$code" != "429" ] && break
        # stderr: stdout is the function's result ("component_id scan_run_id").
        log_info "Vuln notifications: scan-upload rate limit hit (try ${i}), waiting 65s" >&2
        sleep 65
    done
    resp=$(cat "$out")
    rm -f "$out"
    printf '%s' "$resp" | jq -r '"\(.component_id // "") \(.scan_run_id // "")"' 2>/dev/null || true
}

# _vn_run_field run_id jq_filter — one field of GET /vulnerabilities/scan-runs/{id}.
_vn_run_field() {
    admin_curl -sf "${E2E_ADMIN_URL}/api/v1/vulnerabilities/scan-runs/$1" 2>/dev/null | jq -r "$2" 2>/dev/null || true
}

_vn_wait_run_done() {
    local st="" i
    for i in $(seq 1 60); do
        st=$(_vn_run_field "$1" '.status // ""')
        case "$st" in done|failed) break ;; esac
        sleep 1
    done
    echo "$st"
}

# _vn_runs component_id — newest 50 runs of the component as a JSON array.
_vn_runs() {
    admin_curl -sf "${E2E_ADMIN_URL}/api/v1/vulnerabilities/components/$1/scans?limit=50" 2>/dev/null \
        | jq -c '.items // []' 2>/dev/null || echo '[]'
}

# _vn_max_run component_id — highest scan run id of the component (0 when none).
_vn_max_run() {
    _vn_runs "$1" | jq -r 'map(.id) | max // 0' 2>/dev/null || echo 0
}

# _vn_finished_rescans component_id after_id — finished scheduled runs newer than after_id,
# oldest first, as a JSON array.
_vn_finished_rescans() {
    _vn_runs "$1" | jq -c --argjson a "$2" \
        '[.[] | select(.trigger == "rescan" and .id > $a and (.status == "done" or .status == "failed"))] | sort_by(.id)' \
        2>/dev/null || echo '[]'
}

# _vn_new_critical_sum component_id after_id — sum of new_critical_count over the
# component's finished scheduled runs newer than after_id.
_vn_new_critical_sum() {
    _vn_finished_rescans "$1" "$2" | jq '[.[].new_critical_count // 0] | add // 0' 2>/dev/null || echo 0
}

# _vn_wait_sweeps n comp:after... — wait until every component has n finished scheduled
# runs newer than its marker. Sweeps run one after another and a sweep's notifier hook
# runs before the next sweep starts, so n=2 guarantees the hook of the sweep holding
# each component's first new run has finished. Returns 1 on timeout.
_vn_wait_sweeps() {
    local n="$1" pair comp after cnt ok deadline
    shift
    deadline=$(( $(date +%s) + (n + 2) * $(_vn_interval_secs) + 120 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        ok=1
        for pair in "$@"; do
            comp="${pair%%:*}"
            after="${pair#*:}"
            cnt=$(_vn_finished_rescans "$comp" "$after" | jq 'length' 2>/dev/null || echo 0)
            if [ "${cnt:-0}" -lt "$n" ] 2>/dev/null; then
                ok=0
                break
            fi
        done
        [ "$ok" = 1 ] && return 0
        sleep 3
    done
    return 1
}

# _vn_arm package vulns_json — set the mock's vulnerability list for the package.
_vn_arm() {
    curl -s -o /dev/null -w "%{http_code}" -X PUT \
        "${VN_OSV_MOCK_URL}/_mock/packages/PyPI/$1" \
        -H "Content-Type: application/json" -d "{\"vulns\":$2}" || true
}

# _vn_mails token — every caught message with a To address containing token, as
# [{id, to:[addresses], subject}].
_vn_mails() {
    curl -sf "${VN_MAILPIT_URL}/api/v1/messages?limit=1000" 2>/dev/null \
        | jq -c --arg t "$1" '[.messages[]? | {id: .ID, subject: .Subject, to: [.To[]?.Address | ascii_downcase]}
            | select(any(.to[]; contains($t)))]' 2>/dev/null || echo '[]'
}

# _vn_mail_total — number of messages in the catcher, whoever they went to.
# The per-token counts cannot see a message sent to some other address (a
# fallback or digest recipient); the total can.
_vn_mail_total() {
    curl -sf "${VN_MAILPIT_URL}/api/v1/messages?limit=1" 2>/dev/null | jq -r '.total // empty' 2>/dev/null || true
}

# _vn_mail_text id — plain-text body of one message.
_vn_mail_text() {
    curl -sf "${VN_MAILPIT_URL}/api/v1/message/$1" 2>/dev/null | jq -r '.Text // ""' 2>/dev/null || true
}

# _vn_mails_to mails_json address — messages addressed to address, oldest first.
_vn_mails_to() {
    printf '%s' "$1" | jq -c --arg a "$2" '[.[] | select(any(.to[]; . == $a))] | reverse' 2>/dev/null || echo '[]'
}

# _vn_audit_rows project_id — vuln_notification_sent rows of the project (newest first).
_vn_audit_rows() {
    api_get "/api/v1/audit?event_type=vuln_notification_sent&per_page=200" 2>/dev/null \
        | jq -c --arg p "$1" '[.data[]? | select(((.project_id // 0) | tostring) == $p)]' 2>/dev/null || echo '[]'
}

# _vn_check_one_message desc mails_json address expected_to_csv must_contain... -- must_not...
# Asserts exactly one message reached address, addressed to exactly expected_to_csv,
# whose body contains every must_contain and none of the must_not strings.
_vn_check_one_message() {
    local desc="$1" mails="$2" addr="$3" want_to="$4" got_to id text s
    shift 4
    local list count
    list=$(_vn_mails_to "$mails" "$addr")
    count=$(printf '%s' "$list" | jq 'length' 2>/dev/null || echo 0)
    assert_eq "${desc}: exactly one message to ${addr%%@*}" "1" "$count"
    [ "$count" = "1" ] || return 0
    got_to=$(printf '%s' "$list" | jq -r '.[0].to | sort | join(",")' 2>/dev/null || true)
    assert_eq "${desc}: addressed only to its own project's recipients" "$want_to" "$got_to"
    id=$(printf '%s' "$list" | jq -r '.[0].id' 2>/dev/null || true)
    text=$(_vn_mail_text "$id")
    local mode="in"
    for s in "$@"; do
        if [ "$s" = "--" ]; then mode="out"; continue; fi
        if [ "$mode" = "in" ]; then
            assert_contains "${desc}: body lists ${s}" "$s" "$text"
        elif [[ "$text" == *"$s"* ]]; then
            log_fail "${desc}: body must not contain '${s}'"
        else
            log_pass "${desc}: body does not contain ${s}"
        fi
    done
}

test_vuln_notifications() {
    log_section "Vuln notifications: per-project new-CRITICAL e-mail (#403 G6)"

    if [ "${E2E_VULN_NOTIFY:-false}" != "true" ]; then
        log_skip "Vuln notifications: not enabled in this pass (needs osv-mock + mailpit + short vuln_scan.rescan.interval)"
        return 0
    fi
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" != "true" ] || [ -z "${SGW_PROXY_TOKEN:-}" ]; then
        log_skip "Vuln notifications: needs proxy auth (SBOM upload uses the global token)"
        return 0
    fi
    local pre
    pre=$(admin_curl -s -o /dev/null -w "%{http_code}" "${E2E_ADMIN_URL}/api/v1/vulnerabilities/summary" || true)
    if [ "$pre" = "503" ]; then
        log_skip "Vuln notifications: vulnerability scan disabled"
        return 0
    fi
    # The pass asked for this suite, so missing infrastructure is a failure.
    if ! curl -sf "${VN_OSV_MOCK_URL}/_mock/health" >/dev/null 2>&1; then
        log_fail "Vuln notifications: osv-mock not reachable at ${VN_OSV_MOCK_URL}"
        return 0
    fi
    if ! curl -sf "${VN_MAILPIT_URL}/api/v1/messages?limit=1" >/dev/null 2>&1; then
        log_fail "Vuln notifications: mailpit not reachable at ${VN_MAILPIT_URL}"
        return 0
    fi

    local tok mtok pkg cve1 cve2
    tok="$(date +%s)$(( RANDOM % 10000 ))"
    mtok="m${tok}"
    pkg="sgw-e2e-notify-${tok}"
    cve1="SGW-E2E-${tok}-1"
    cve2="SGW-E2E-${tok}-2"
    local a1="vn-a1-${mtok}@e2e-notify.test" a2="vn-a2-${mtok}@e2e-notify.test"
    local b1="vn-b1-${mtok}@e2e-notify.test"

    # ------------------------------------------------------------------
    # Setup: projects, recipients, components (mock not armed yet).
    # ------------------------------------------------------------------
    local la lb lc pa pb pc
    la=$(e2e_unique_label "vn-a")
    lb=$(e2e_unique_label "vn-b")
    lc=$(e2e_unique_label "vn-c")
    pa=$(e2e_project_id "$la")
    pb=$(e2e_project_id "$lb")
    pc=$(e2e_project_id "$lc")
    if [ -z "$pa" ] || [ -z "$pb" ] || [ -z "$pc" ]; then
        log_fail "Vuln notifications: cannot create projects A/B/C (a='${pa}' b='${pb}' c='${pc}')"
        return 0
    fi
    log_info "Vuln notifications: A=${la} (${pa}) B=${lb} (${pb}) C=${lc} (${pc}) package=${pkg}"

    local resp delivery
    resp=$(admin_curl -sf -X PUT "${E2E_ADMIN_URL}/api/v1/projects/${pa}/notification-recipients" \
        -H "Content-Type: application/json" \
        -d "$(jq -cn --arg x "$a2" --arg y "$(printf '%s' "$a1" | tr '[:lower:]' '[:upper:]')" '{recipients:[$x, $y, $x]}')" \
        2>/dev/null || true)
    # Stored lower-cased, de-duplicated and sorted.
    assert_eq "Vuln notifications: A's recipients stored normalised" "${a1},${a2}" \
        "$(printf '%s' "$resp" | jq -r '.recipients | join(",")' 2>/dev/null || true)"
    delivery=$(printf '%s' "$resp" | jq -r '.delivery_enabled' 2>/dev/null || true)
    if [ "$delivery" != "true" ]; then
        log_fail "Vuln notifications: delivery_enabled='${delivery}' — the pass did not enable vuln_scan.notifications"
        return 0
    fi
    resp=$(admin_curl -sf -X PUT "${E2E_ADMIN_URL}/api/v1/projects/${pb}/notification-recipients" \
        -H "Content-Type: application/json" -d "$(jq -cn --arg x "$b1" '{recipients:[$x]}')" 2>/dev/null || true)
    assert_eq "Vuln notifications: B's recipients stored" "$b1" \
        "$(printf '%s' "$resp" | jq -r '.recipients | join(",")' 2>/dev/null || true)"
    assert_eq "Vuln notifications: C has no recipients" "0" \
        "$(api_get "/api/v1/projects/${pc}/notification-recipients" 2>/dev/null | jq -r '.recipients | length' 2>/dev/null || true)"
    assert_eq "Vuln notifications: a display-name recipient is rejected (400)" "400" \
        "$(admin_curl -s -o /dev/null -w "%{http_code}" -X PUT "${E2E_ADMIN_URL}/api/v1/projects/${pc}/notification-recipients" \
            -H "Content-Type: application/json" -d '{"recipients":["Team <team@e2e-notify.test>"]}' || true)"

    local ca cb cc ra rb rc
    read -r ca ra <<<"$(_vn_upload "$la" "vn-comp-a" "$pkg")" || true
    read -r cb rb <<<"$(_vn_upload "$lb" "vn-comp-b" "$pkg")" || true
    read -r cc rc <<<"$(_vn_upload "$lc" "vn-comp-c" "$pkg")" || true
    if [ -z "$ra" ] || [ -z "$rb" ] || [ -z "$rc" ]; then
        log_fail "Vuln notifications: SBOM upload failed (a='${ca}/${ra}' b='${cb}/${rb}' c='${cc}/${rc}')"
        return 0
    fi
    local r
    for r in "$ra" "$rb" "$rc"; do
        assert_eq "Vuln notifications: upload scan ${r} finishes" "done" "$(_vn_wait_run_done "$r")"
    done
    assert_eq "Vuln notifications: upload scan sees no CRITICAL before the CVE is published" "0" \
        "$(_vn_run_field "$ra" '.critical_count // 0')"

    # ------------------------------------------------------------------
    # Phase 1: CVE1 is published; the scheduled rescan finds it.
    # pre_* markers are taken before arming, ma/mb/mc after: a sweep in flight while
    # the mock is armed may or may not see the CVE, so the waits count only runs
    # created after arming, and the new_critical_count sums cover both.
    # ------------------------------------------------------------------
    local pre_a pre_c total0
    pre_a=$(_vn_max_run "$ca"); pre_c=$(_vn_max_run "$cc")
    total0=$(_vn_mail_total)
    if ! [[ "$total0" =~ ^[0-9]+$ ]]; then
        log_fail "Vuln notifications: cannot read the mailpit message total (got '${total0}')"
        return 0
    fi
    assert_eq "Vuln notifications: mock armed with ${cve1}" "200" \
        "$(_vn_arm "$pkg" "[{\"id\":\"${cve1}\",\"score\":9.8,\"fixed\":\"1.0.1\"}]")"
    local ma mb mc
    ma=$(_vn_max_run "$ca"); mb=$(_vn_max_run "$cb"); mc=$(_vn_max_run "$cc")
    if ! _vn_wait_sweeps 2 "${ca}:${ma}" "${cb}:${mb}" "${cc}:${mc}"; then
        log_fail "Vuln notifications: no two rescan sweeps within the timeout (is vuln_scan.rescan.interval short in this pass?)"
        _vn_arm "$pkg" "[]" >/dev/null
        return 0
    fi
    # Exactly one rescan run per component reports the CVE as new; C has the finding
    # too, so "C got no mail" is about recipients, not about a missing finding.
    assert_eq "Vuln notifications: C's rescans found the new CRITICAL once" "1" "$(_vn_new_critical_sum "$cc" "$pre_c")"
    assert_eq "Vuln notifications: A's rescans found the new CRITICAL once" "1" "$(_vn_new_critical_sum "$ca" "$pre_a")"

    local mails
    mails=$(_vn_mails "$mtok")
    assert_eq "Vuln notifications: phase 1 sent exactly two messages (A and B)" "2" \
        "$(printf '%s' "$mails" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: phase 1 added exactly two messages to the catcher (no other recipient)" \
        "$(( total0 + 2 ))" "$(_vn_mail_total)"
    _vn_check_one_message "Vuln notifications: A" "$mails" "$a1" "${a1},${a2}" \
        "$cve1" "$pkg 1.0.0" "fixed in 1.0.1" "vn-comp-a" "project ${la}" "/projects/${pa}" -- "$lb" "$lc"
    _vn_check_one_message "Vuln notifications: B" "$mails" "$b1" "$b1" \
        "$cve1" "vn-comp-b" "project ${lb}" -- "$la" "$lc"
    assert_contains "Vuln notifications: A's subject names CRITICAL and the project" \
        "new CRITICAL vulnerability in project ${la}" \
        "$(printf '%s' "$mails" | jq -r --arg a "$a1" '.[] | select(any(.to[]; . == $a)) | .subject' 2>/dev/null || true)"
    assert_eq "Vuln notifications: no message mentions project C" "0" \
        "$(printf '%s' "$mails" | jq --arg c "$lc" '[.[] | select(.subject | contains($c))] | length' 2>/dev/null || echo 0)"

    local aud_a aud_b
    aud_a=$(_vn_audit_rows "$pa")
    aud_b=$(_vn_audit_rows "$pb")
    assert_eq "Vuln notifications: one vuln_notification_sent row for A" "1" "$(printf '%s' "$aud_a" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: one vuln_notification_sent row for B" "1" "$(printf '%s' "$aud_b" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: no vuln_notification_sent row for C" "0" "$(_vn_audit_rows "$pc" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: A's audit row counts 2 recipients and 1 finding" "2/1" \
        "$(printf '%s' "$aud_a" | jq -r '.[0].metadata_json | fromjson | "\(.recipient_count)/\(.finding_count)"' 2>/dev/null || true)"
    assert_eq "Vuln notifications: A's audit row lists A's component" "true" \
        "$(printf '%s' "$aud_a" | jq --argjson c "$ca" '.[0].metadata_json | fromjson | .component_ids | index($c) != null' 2>/dev/null || true)"
    if printf '%s' "$aud_a$aud_b" | grep -q -e "$mtok" -e '@e2e-notify'; then
        log_fail "Vuln notifications: vuln_notification_sent audit rows contain a recipient address"
    else
        log_pass "Vuln notifications: vuln_notification_sent audit rows carry no recipient address"
    fi

    # ------------------------------------------------------------------
    # Phase 2: CVE2 is published too; B ignores it beforehand.
    # ------------------------------------------------------------------
    local ign
    ign=$(admin_curl -s -o /dev/null -w "%{http_code}" -X POST \
        "${E2E_ADMIN_URL}/api/v1/vulnerabilities/components/${cb}/ignores" \
        -H "Content-Type: application/json" \
        -d "$(jq -cn --arg c "$cve2" --arg p "$pkg" '{cve_id:$c, package_name:$p, reason:"E2E: notification suppression"}')" || true)
    assert_eq "Vuln notifications: B ignores ${cve2} (201)" "201" "$ign"
    assert_eq "Vuln notifications: mock armed with ${cve1} + ${cve2}" "200" \
        "$(_vn_arm "$pkg" "[{\"id\":\"${cve1}\",\"score\":9.8,\"fixed\":\"1.0.1\"},{\"id\":\"${cve2}\",\"score\":9.1}]")"
    ma=$(_vn_max_run "$ca"); mb=$(_vn_max_run "$cb"); mc=$(_vn_max_run "$cc")
    if ! _vn_wait_sweeps 2 "${ca}:${ma}" "${cb}:${mb}" "${cc}:${mc}"; then
        log_fail "Vuln notifications: phase 2 rescan sweeps did not finish within the timeout"
        _vn_arm "$pkg" "[]" >/dev/null
        return 0
    fi

    mails=$(_vn_mails "$mtok")
    local list_a
    list_a=$(_vn_mails_to "$mails" "$a1")
    assert_eq "Vuln notifications: A got exactly one more message (2 in total)" "2" \
        "$(printf '%s' "$list_a" | jq 'length' 2>/dev/null || echo 0)"
    local second_a text_a
    second_a=$(printf '%s' "$list_a" | jq -r '.[1].id // empty' 2>/dev/null || true)
    text_a=$(_vn_mail_text "$second_a")
    assert_contains "Vuln notifications: A's second message lists ${cve2}" "$cve2" "$text_a"
    if [[ "$text_a" == *"$cve1"* ]]; then
        log_fail "Vuln notifications: ${cve1} mailed to A twice (idempotence broken)"
    else
        log_pass "Vuln notifications: ${cve1} not mailed again (idempotent across cycles)"
    fi
    assert_eq "Vuln notifications: B got nothing new (CVE2 ignored, CVE1 already known)" "1" \
        "$(_vn_mails_to "$mails" "$b1" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: total messages after phase 2 is 3" "3" \
        "$(printf '%s' "$mails" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: the catcher holds exactly three new messages after phase 2" \
        "$(( total0 + 3 ))" "$(_vn_mail_total)"
    assert_eq "Vuln notifications: two vuln_notification_sent rows for A" "2" "$(_vn_audit_rows "$pa" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: still one vuln_notification_sent row for B" "1" "$(_vn_audit_rows "$pb" | jq 'length' 2>/dev/null || echo 0)"
    assert_eq "Vuln notifications: still no vuln_notification_sent row for C" "0" "$(_vn_audit_rows "$pc" | jq 'length' 2>/dev/null || echo 0)"

    # ------------------------------------------------------------------
    # Personal data stays out of the audit log and the gate log.
    # ------------------------------------------------------------------
    if db_available; then
        local leaked
        leaked=$(db_exec "SELECT COUNT(*) FROM audit_log WHERE COALESCE(reason,'') LIKE '%${mtok}%'
            OR COALESCE(metadata_json,'') LIKE '%${mtok}%' OR COALESCE(user_email,'') LIKE '%${mtok}%'
            OR COALESCE(artifact_id,'') LIKE '%${mtok}%'" || true)
        assert_eq "Vuln notifications: no audit row anywhere contains a recipient address" "0" "${leaked:-x}"
    else
        log_skip "Vuln notifications: audit-wide address check needs PostgreSQL"
    fi
    if [ -f "$VN_GATE_LOG" ]; then
        sleep 1
        if grep -q "$mtok" "$VN_GATE_LOG"; then
            log_fail "Vuln notifications: gate log contains a recipient address"
        else
            log_pass "Vuln notifications: gate log contains no recipient address"
        fi
        if grep -q "new-critical notification sent" "$VN_GATE_LOG"; then
            log_pass "Vuln notifications: gate logged the send (counts only)"
        else
            log_fail "Vuln notifications: gate log has no 'new-critical notification sent' line"
        fi
    else
        log_skip "Vuln notifications: gate log not mounted, log checks skipped"
    fi

    # ------------------------------------------------------------------
    # Cleanup: stop findings and mail for these projects; drop the caught mail.
    # ------------------------------------------------------------------
    _vn_arm "$pkg" "[]" >/dev/null
    local p
    for p in "$pa" "$pb"; do
        admin_curl -s -o /dev/null -X PUT "${E2E_ADMIN_URL}/api/v1/projects/${p}/notification-recipients" \
            -H "Content-Type: application/json" -d '{"recipients":[]}' || true
    done
    # Never send an empty ID list: mailpit's DELETE /api/v1/messages without IDs
    # deletes every message.
    local ids
    ids=$(printf '%s' "$mails" | jq -c 'map(.id)' 2>/dev/null || echo '[]')
    if [ -n "$ids" ] && [ "$ids" != "[]" ]; then
        curl -s -o /dev/null -X DELETE "${VN_MAILPIT_URL}/api/v1/messages" \
            -H "Content-Type: application/json" -d "{\"IDs\":${ids}}" || true
    fi
}
