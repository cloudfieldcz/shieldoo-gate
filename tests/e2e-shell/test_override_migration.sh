#!/usr/bin/env bash
# test_override_migration.sh — migrations 041 (override replication, #385) and
# 044 (soft quarantine marker) on a live PostgreSQL database.
#
# The gate has already applied both migrations at startup on an empty DB, so
# this suite seeds legacy-shaped rows (global ALLOW/DENY, another project's
# ALLOW, a shorter own expiry, revoked, expired, unmarked quarantines), runs the
# migration SQL files again from the test runner (both are idempotent), and
# then checks the rows and what each project gets from the proxy.
#
# Running 041 copies EVERY active ALLOW row into every project, also rows that
# earlier suites created. run_all.sh therefore calls this suite LAST.
#
# PostgreSQL passes only (pass 2/3); self-skips elsewhere.
# Sourced by run_all.sh; do NOT set -e here.

_MIG_DIR="${E2E_MIGRATIONS_DIR:-/tests/migrations}"
_MIG_MARKER="(auto-added to this project by migration 041)"

_mig_run_file() {
    PGPASSWORD=shieldoo_e2e_pass psql -h postgres -U shieldoo -d shieldoo_e2e \
        -v ON_ERROR_STOP=1 -q -f "$1" >/dev/null 2>&1
}

# _mig_seed_override project_id_or_NULL name kind expires_sql revoked reason → id
_mig_seed_override() {
    db_exec "INSERT INTO policy_overrides (ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked)
             VALUES ('npm', '$2', '', 'package', $1, '$3', '$6', 'e2e-seed', NOW() - INTERVAL '1 day', $4, $5) RETURNING id" | sed -n 1p
}

# _mig_rows project_id name → "kind|revoked|reason|expires_set" lines for that project
_mig_rows() {
    db_exec "SELECT kind || '|' || revoked || '|' || reason || '|' || (expires_at IS NOT NULL)
               FROM policy_overrides WHERE project_id = $1 AND ecosystem = 'npm' AND name = '$2' ORDER BY id"
}

_mig_active_allow() {
    db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id = $1 AND ecosystem = 'npm' AND name = '$2' AND kind = 'allow' AND revoked = FALSE"
}

_mig_fingerprint() {
    db_exec "SELECT COUNT(*) || ':' || md5(string_agg(id || ':' || revoked || ':' || reason || ':' || COALESCE(project_id, 0), ',' ORDER BY id)) FROM policy_overrides"
}

test_override_migration() {
    log_section "Migration 041: override replication into every project (#385)"
    if ! db_available; then
        log_skip "Migration 041: needs PostgreSQL (pass 2/3)"
        return
    fi
    if [ "${SGW_PROXY_AUTH_ENABLED:-false}" != "true" ] || [ -z "${SGW_PROXY_TOKEN:-}" ]; then
        log_skip "Migration 041: proxy checks need proxy auth"
        return
    fi
    if [ ! -f "${_MIG_DIR}/041_replicate_overrides_to_projects.sql" ]; then
        log_fail "Migration 041: SQL file missing in ${_MIG_DIR} (rebuild the test-runner image)"
        return
    fi

    # Projects that exist when the migration runs.
    local l1 l2 l3 p1 p2 p3
    l1=$(e2e_unique_label mig-p1); l2=$(e2e_unique_label mig-p2); l3=$(e2e_unique_label mig-p3)
    p1=$(e2e_project_id "$l1"); p2=$(e2e_project_id "$l2"); p3=$(e2e_project_id "$l3")
    if [ -z "$p1" ] || [ -z "$p2" ] || [ -z "$p3" ]; then
        log_fail "Migration 041: cannot create projects"
        return
    fi

    # Typosquat names (pre-scan blocks them without an override) for the
    # proxy checks; plain names for the SQL-only cases.
    local n1="axois" n2="expresss" n4="chalkk" n7="momnet"
    local sfx
    sfx=$(date +%s)
    local n3="e2e-mig-n3-${sfx}" n5="e2e-mig-n5-${sfx}" n6="e2e-mig-n6-${sfx}" n8="e2e-mig-n8-${sfx}"
    # The pre-scan is on in config.e2e.yaml, so an unblocked seed name is a
    # failure. The SQL assertions still run; only the proxy checks, which
    # would prove nothing without the block, are skipped.
    local n proxy_ok=1
    for n in "$n1" "$n2" "$n4" "$n7"; do
        if [ "$(e2e_gate_outcome "$l1" GET "${E2E_NPM_URL}/${n}")" != "gate_block" ]; then
            log_fail "Migration 041: npm '${n}' is not blocked by the typosquat pre-scan"
            proxy_ok=0
        fi
    done
    if [ "$proxy_ok" = 1 ]; then
        log_pass "Migration 041: seed names are blocked for every project before the migration"
    fi

    # Legacy-shaped rows.
    _mig_seed_override NULL "$n1" allow NULL FALSE "global allow" >/dev/null
    _mig_seed_override "$p1" "$n2" allow NULL FALSE "p1 allow" >/dev/null
    _mig_seed_override NULL "$n3" allow "NOW() + INTERVAL '2 days'" FALSE "global allow 2d" >/dev/null
    _mig_seed_override "$p2" "$n3" allow "NOW() + INTERVAL '1 hour'" FALSE "p2 allow 1h" >/dev/null
    _mig_seed_override NULL "$n4" allow NULL TRUE "global allow revoked" >/dev/null
    _mig_seed_override NULL "$n5" allow "NOW() - INTERVAL '1 hour'" FALSE "global allow expired" >/dev/null
    _mig_seed_override NULL "$n6" deny NULL FALSE "global deny" >/dev/null
    _mig_seed_override NULL "$n7" allow NULL FALSE "global allow n7" >/dev/null
    _mig_seed_override "$p3" "$n7" deny NULL FALSE "p3 deny n7" >/dev/null
    _mig_seed_override NULL "$n8" allow NULL FALSE "global allow n8" >/dev/null
    _mig_seed_override "$p1" "$n8" allow "NOW() - INTERVAL '1 hour'" FALSE "p1 allow n8 expired" >/dev/null

    # Before the migration a global row matches nothing (ADR-023).
    if [ "$proxy_ok" = 1 ]; then
        e2e_assert_blocked "Migration 041: before: a global ALLOW does not apply to P1" \
            "$(e2e_gate_outcome "$l1" GET "${E2E_NPM_URL}/${n1}")"
    fi

    if _mig_run_file "${_MIG_DIR}/041_replicate_overrides_to_projects.sql"; then
        log_pass "Migration 041: SQL file ran"
    else
        log_fail "Migration 041: SQL file failed"
        return
    fi

    # N1 — global ALLOW → one marked copy per project, global revoked.
    local p
    for p in "$p1" "$p2" "$p3"; do
        assert_eq "Migration 041: global ALLOW '${n1}' copied into project ${p}" "1" "$(_mig_active_allow "$p" "$n1")"
    done
    assert_contains "Migration 041: copy reason carries the marker" "global allow ${_MIG_MARKER}" "$(_mig_rows "$p2" "$n1")"
    assert_eq "Migration 041: copy keeps created_by" "e2e-seed" \
        "$(db_exec "SELECT DISTINCT created_by FROM policy_overrides WHERE project_id = ${p2} AND name = '${n1}'")"
    assert_eq "Migration 041: global ALLOW '${n1}' revoked with the migration suffix" "1" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NULL AND name = '${n1}' AND revoked = TRUE AND reason LIKE '%(revoked by migration 041: overrides are per project now)'")"

    # N2 — another project's ALLOW → copied into P2/P3; P1's own row unchanged.
    assert_eq "Migration 041: P1's ALLOW '${n2}' copied into P2" "1" "$(_mig_active_allow "$p2" "$n2")"
    assert_eq "Migration 041: P1's ALLOW '${n2}' copied into P3" "1" "$(_mig_active_allow "$p3" "$n2")"
    assert_eq "Migration 041: P1's own row is untouched" "allow|false|p1 allow|false" "$(_mig_rows "$p1" "$n2")"

    # N3 — own ALLOW with a shorter expiry → revoked and replaced by the longer copy.
    assert_eq "Migration 041: P2's shorter own ALLOW '${n3}' revoked with the reason suffix" "1" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${p2} AND name = '${n3}' AND revoked = TRUE AND reason LIKE '%(revoked by migration 041: expires before the copied override)'")"
    assert_eq "Migration 041: P2 holds the 2-day copy of '${n3}'" "1" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${p2} AND name = '${n3}' AND revoked = FALSE AND expires_at > NOW() + INTERVAL '1 day'")"

    # N8 — own ALLOW that expired but was never revoked still holds the
    # unique active slot; it is revoked so the global copy can take its place.
    assert_eq "Migration 041: P1's expired own ALLOW '${n8}' revoked with the reason suffix" "1" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${p1} AND name = '${n8}' AND revoked = TRUE AND reason = 'p1 allow n8 expired (revoked by migration 041: expired, replaced by copy)'")"
    assert_eq "Migration 041: P1 holds an active non-expiring copy of '${n8}'" "1" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id = ${p1} AND name = '${n8}' AND revoked = FALSE AND expires_at IS NULL AND reason = 'global allow n8 ${_MIG_MARKER}'")"

    # N4/N5/N6 — revoked, expired and DENY rows are never copied.
    assert_eq "Migration 041: revoked global ALLOW '${n4}' not copied" "0" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NOT NULL AND name = '${n4}'")"
    assert_eq "Migration 041: expired global ALLOW '${n5}' not copied" "0" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NOT NULL AND name = '${n5}'")"
    assert_eq "Migration 041: global DENY '${n6}' not copied" "0" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NOT NULL AND name = '${n6}'")"
    assert_eq "Migration 041: no active global rows remain" "0" \
        "$(db_exec "SELECT COUNT(*) FROM policy_overrides WHERE project_id IS NULL AND revoked = FALSE")"

    # Idempotent: a second run changes nothing.
    local fp1 fp2
    fp1=$(_mig_fingerprint)
    _mig_run_file "${_MIG_DIR}/041_replicate_overrides_to_projects.sql" || true
    fp2=$(_mig_fingerprint)
    assert_eq "Migration 041: a second run changes nothing" "$fp1" "$fp2"

    # What each project gets from the proxy.
    if [ "$proxy_ok" != 1 ]; then
        log_skip "Migration 041: proxy checks skipped, the seed names were not blocked before the migration (failed above)"
        _test_mark_soft_quarantines "$l1" "$p1" "$l2"
        return
    fi
    local p4 l4
    l4=$(e2e_unique_label mig-p4)
    p4=$(e2e_project_id "$l4")
    e2e_assert_passed "Migration 041: proxy: P1 passes '${n1}' (copied global ALLOW)" "$(e2e_gate_outcome "$l1" GET "${E2E_NPM_URL}/${n1}")"
    e2e_assert_passed "Migration 041: proxy: P2 passes '${n1}' (copied global ALLOW)" "$(e2e_gate_outcome "$l2" GET "${E2E_NPM_URL}/${n1}")"
    e2e_assert_blocked "Migration 041: proxy: a project created after the migration gets no copy of '${n1}'" "$(e2e_gate_outcome "$l4" GET "${E2E_NPM_URL}/${n1}")"
    e2e_assert_passed "Migration 041: proxy: P2 passes '${n2}' (copied from P1)" "$(e2e_gate_outcome "$l2" GET "${E2E_NPM_URL}/${n2}")"
    e2e_assert_passed "Migration 041: proxy: P1 still passes '${n2}' (own row)" "$(e2e_gate_outcome "$l1" GET "${E2E_NPM_URL}/${n2}")"
    e2e_assert_blocked "Migration 041: proxy: revoked global ALLOW '${n4}' gives P1 nothing" "$(e2e_gate_outcome "$l1" GET "${E2E_NPM_URL}/${n4}")"
    e2e_assert_blocked "Migration 041: proxy: P3's own DENY beats the copied ALLOW for '${n7}'" "$(e2e_gate_outcome "$l3" GET "${E2E_NPM_URL}/${n7}")"
    e2e_assert_passed "Migration 041: proxy: P1 passes '${n7}' (copied global ALLOW)" "$(e2e_gate_outcome "$l1" GET "${E2E_NPM_URL}/${n7}")"

    _test_mark_soft_quarantines "$l1" "$p1" "$l2"
}

# Migration 044 — legacy quarantines get the soft marker; hard ones do not.
_test_mark_soft_quarantines() {
    local la="$1" pa="$2" lb="$3"
    log_section "Migration 044: soft quarantine marker for legacy rows"
    if [ ! -f "${_MIG_DIR}/044_mark_soft_quarantines.sql" ]; then
        log_fail "Migration 044: SQL file missing in ${_MIG_DIR}"
        return
    fi

    local sfx
    sfx=$(date +%s)
    # id-suffix|legacy reason (NULL = SQL NULL)|expected reason after 044
    local cases
    cases=$(cat <<'EOF'
lic-reeval|license policy: MIT blocked|soft quarantine: license policy: MIT blocked
lic-fresh|license "GPL-3.0-only" blocked by policy|soft quarantine: license policy: license "GPL-3.0-only" blocked by policy
verdict|SUSPICIOUS verdict from guarddog|soft quarantine: SUSPICIOUS verdict from guarddog
typosquat|typosquat pre-scan: close to lodash|soft quarantine: typosquat pre-scan: close to lodash
integrity|INTEGRITY VIOLATION: sha mismatch|INTEGRITY VIOLATION: sha mismatch
tagmut|tag mutability detected: digest changed|tag mutability detected: digest changed
sandbox|sandbox behavioral analysis: malware|sandbox behavioral analysis: malware
manual|manual quarantine via API|manual quarantine via API
feed|threat feed: known bad|threat feed: known bad
empty||
marked|soft quarantine: already marked|soft quarantine: already marked
EOF
)
    local key reason want aid
    while IFS='|' read -r key reason want; do
        aid="npm:e2e-mig044-${key}-${sfx}:1.0.0"
        db_exec "INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
                 VALUES ('${aid}', 'npm', 'e2e-mig044-${key}-${sfx}', '1.0.0', 'https://example.invalid', '', 0, NOW(), NOW(), '')" >/dev/null
        db_exec "INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at)
                 VALUES ('${aid}', 'QUARANTINED', '${reason//\'/\'\'}', NOW())" >/dev/null
    done <<<"$cases"

    # A real cached artifact with an unmarked scanner verdict: hard before 044.
    local url="${E2E_NPM_URL}/is-number/-/is-number-6.0.0.tgz" real="" oid
    if [ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url")" = "200" ]; then
        real=$(db_exec "SELECT id FROM artifacts WHERE ecosystem='npm' AND name='is-number' AND version='6.0.0'")
    fi
    if [ -n "$real" ]; then
        db_exec "UPDATE artifact_status SET status='QUARANTINED', quarantine_reason='SUSPICIOUS verdict (legacy row)', quarantined_at=NOW() WHERE artifact_id='${real}'" >/dev/null
        oid=$(e2e_create_override "$pa" npm is-number allow)
        e2e_assert_blocked "Migration 044: proxy: an unmarked legacy verdict is hard, A's ALLOW does not lift it" \
            "$(e2e_gate_outcome "$la" GET "$url")"
    else
        log_skip "Migration 044: is-number 6.0.0 not cached; proxy check skipped"
    fi

    if _mig_run_file "${_MIG_DIR}/044_mark_soft_quarantines.sql"; then
        log_pass "Migration 044: SQL file ran"
    else
        log_fail "Migration 044: SQL file failed"
        return
    fi
    local got
    while IFS='|' read -r key reason want; do
        aid="npm:e2e-mig044-${key}-${sfx}:1.0.0"
        got=$(db_exec "SELECT COALESCE(quarantine_reason, '') FROM artifact_status WHERE artifact_id='${aid}'")
        assert_eq "Migration 044: ${key}: reason after migration" "$want" "$got"
    done <<<"$cases"

    local fp1 fp2
    fp1=$(db_exec "SELECT md5(string_agg(artifact_id || ':' || COALESCE(quarantine_reason, ''), ',' ORDER BY artifact_id)) FROM artifact_status")
    _mig_run_file "${_MIG_DIR}/044_mark_soft_quarantines.sql" || true
    fp2=$(db_exec "SELECT md5(string_agg(artifact_id || ':' || COALESCE(quarantine_reason, ''), ',' ORDER BY artifact_id)) FROM artifact_status")
    assert_eq "Migration 044: a second run changes nothing" "$fp1" "$fp2"

    if [ -n "$real" ]; then
        assert_eq "Migration 044: proxy: A with ALLOW is served once the verdict is marked soft" "200" \
            "$(curl -s -o /dev/null -w "%{http_code}" --max-time 300 -u "${la}:${SGW_PROXY_TOKEN}" "$url")"
        e2e_assert_blocked "Migration 044: proxy: B (no override) stays blocked" "$(e2e_gate_outcome "$lb" GET "$url")"
        if [ -n "$oid" ]; then e2e_revoke_override "$oid" >/dev/null; fi
        db_exec "UPDATE artifact_status SET status='CLEAN', quarantine_reason='', quarantined_at=NULL WHERE artifact_id='${real}'" >/dev/null
    fi
}
