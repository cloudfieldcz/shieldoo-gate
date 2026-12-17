#!/usr/bin/env bash
# checks.sh — assertions for the OIDC admin-session lifetime E2E (ADR-011, ADR-024).
#
# Runs INSIDE the `client` container of docker-compose.oidc.yml (started by
# run_oidc.sh). Talks to the gate at http://gate:8080 and the mock IdP at
# http://idp:8080, and reads the gate's SQLite DB from the shared volume.
#
# Contract under test (internal/auth/session.go, handlers.go):
#   - login creates an opaque server-side session; cookie MaxAge = min(ttl, max)
#   - plain authenticated requests do NOT slide the expiry (Validate keeps expires_at)
#   - POST /auth/refresh slides expiry to min(now+ttl, created_at+max) and re-sets MaxAge
#   - once expires_at passes, every request gets 401 and the row is deleted
#   - after created_at+max, refresh cannot revive the session
#   - logout deletes the row server-side; the old cookie is dead
#   - an operator session mints, uses and revokes PATs (api-keys routes need
#     OIDC + proxy_auth); global-token use writes super_token_used audit rows
#
# Timing: TTL=10s, MAX=30s (config.oidc.yaml). Each "still alive" check runs at
# least ~1.5s before the computed expiry, each "dead" check ~2s after it.

set -u

GATE="http://gate:8080"
TTL=10
MAX=30
DB=/gate-data/gate.db
ADMIN_READ="$GATE/api/v1/stats/summary"
PROXY="http://gate:5000/simple/six/"
GLOBAL_TOKEN="${SGW_PROXY_TOKEN:?SGW_PROXY_TOKEN must be set (docker-compose.oidc.yml)}"
CSRF_H="X-Shieldoo-CSRF: 1"
WORK=$(mktemp -d)

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); echo "PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "FAIL: $1"; }
check_eq() { # name expected actual
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected '$2', got '$3')"; fi
}
section() { echo; echo "=== $1 ==="; }

# sleep_until <t0> <offset>: sleep until t0+offset (integer seconds).
sleep_until() {
    local target=$(($1 + $2)) cur
    cur=$(date +%s)
    if [ "$cur" -lt "$target" ]; then sleep $((target - cur)); fi
}
elapsed() { echo $(( $(date +%s) - $1 )); }

sql() { sqlite3 -cmd ".timeout 5000" "$DB" "$1"; }

# login <name>: full Authorization Code + PKCE flow through the mock IdP.
# Prints the opaque session id; leaves headers in $WORK/<name>.hdr.
login() {
    local name=$1 jar="$WORK/$1.jar"
    rm -f "$jar"
    curl -sS -L -c "$jar" -b "$jar" -D "$WORK/$name.hdr" -o /dev/null \
        -w '%{http_code}' "$GATE/auth/login" >"$WORK/$name.code" 2>"$WORK/$name.err"
    awk '$6 == "shieldoo_session" {print $7}' "$jar" | tail -1
}

# api <sid> [url]: admin read with an explicit Cookie header (no cookie jar, so the
# client never drops an "expired" cookie on its own — we test the server's verdict).
api() {
    curl -sS -o /dev/null -w '%{http_code}' -H "Cookie: shieldoo_session=$1" "${2:-$ADMIN_READ}"
}
refresh() { # refresh <sid> [hdrfile]
    curl -sS -o /dev/null -w '%{http_code}' -X POST -H "$CSRF_H" \
        -D "${2:-/dev/null}" -H "Cookie: shieldoo_session=$1" "$GATE/auth/refresh"
}
row_count() { sql "SELECT COUNT(*) FROM sessions WHERE id = '$1';"; }
# seconds between two columns of a session row (julianday handles the +00:00 suffix)
col_diff() { # sid colA colB  -> round(colA - colB) in seconds
    sql "SELECT CAST(ROUND((julianday($2) - julianday($3)) * 86400) AS INTEGER) FROM sessions WHERE id = '$1';"
}
max_age() { # hdrfile -> Max-Age of the last shieldoo_session Set-Cookie
    grep -i '^set-cookie: shieldoo_session=' "$1" | tail -1 | tr -d '\r' | sed -n 's/.*[Mm]ax-[Aa]ge=\([0-9-]*\).*/\1/p'
}

# ---------------------------------------------------------------------------
section "0. Unauthenticated access"
check_eq "health reachable without credentials" "200" \
    "$(curl -sS -o /dev/null -w '%{http_code}' "$GATE/api/v1/health")"
check_eq "admin read without session -> 401" "401" \
    "$(curl -sS -o /dev/null -w '%{http_code}' "$ADMIN_READ")"
check_eq "admin read with forged session id -> 401" "401" "$(api forged-not-a-session)"
check_eq "browser (Accept: text/html) without session -> 302 to login" "302 $GATE/auth/login" \
    "$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Accept: text/html' "$ADMIN_READ")"
check_eq "refresh without session -> 401" "401" \
    "$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H "$CSRF_H" "$GATE/auth/refresh")"

# ---------------------------------------------------------------------------
section "1. Login, idle timeout, background polling does not slide"
SID1=$(login s1); T1=$(date +%s)
check_eq "login flow ends on the SPA (200)" "200" "$(cat "$WORK/s1.code")"
if [ -n "$SID1" ]; then pass "login set shieldoo_session cookie"; else fail "login set shieldoo_session cookie ($(cat "$WORK/s1.err"))"; fi
SETC=$(grep -i '^set-cookie: shieldoo_session=' "$WORK/s1.hdr" | tail -1 | tr -d '\r')
check_eq "session cookie Max-Age = session_ttl" "$TTL" "$(max_age "$WORK/s1.hdr")"
case "$SETC" in *HttpOnly*) pass "session cookie is HttpOnly" ;; *) fail "session cookie is HttpOnly ($SETC)" ;; esac
case "$SETC" in *SameSite=Lax*) pass "session cookie is SameSite=Lax" ;; *) fail "session cookie is SameSite=Lax ($SETC)" ;; esac
case "$SETC" in *Secure*) fail "cookie_insecure=true drops Secure ($SETC)" ;; *) pass "cookie_insecure=true drops Secure" ;; esac
# Opaque id: 32 random bytes, base64url -> 43 chars, not a JWT.
check_eq "session id is opaque 43-char base64url (not a JWT)" "1" "$(printf '%s\n' "$SID1" | grep -Ec '^[A-Za-z0-9_-]{43}$')"

check_eq "authenticated admin read (admin:read) -> 200" "200" "$(api "$SID1")"
UI=$(curl -sS -H "Cookie: shieldoo_session=$SID1" "$GATE/auth/userinfo")
check_eq "/auth/userinfo returns the IdP email" "oidc-admin@e2e.test" "$(echo "$UI" | jq -r '.email // empty')"
check_eq "server-side session row exists" "1" "$(row_count "$SID1")"
check_eq "row stores IdP identity" "e2e-oidc-admin|oidc-admin@e2e.test|1" \
    "$(sql "SELECT subject || '|' || email || '|' || (length(id_token) > 0) FROM sessions WHERE id = '$SID1';")"
check_eq "row expires_at = created_at + session_ttl" "$TTL" "$(col_diff "$SID1" expires_at created_at)"

check_eq "POST /auth/refresh without CSRF header/Origin -> 403" "403" \
    "$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Cookie: shieldoo_session=$SID1" "$GATE/auth/refresh")"

sleep_until "$T1" 4
check_eq "refresh at t+4s (user activity) -> 200" "200" "$(refresh "$SID1" "$WORK/s1.ref")"
T1R=$(date +%s)
check_eq "refreshed cookie Max-Age follows new expiry (~ttl)" "ok" \
    "$(m=$(max_age "$WORK/s1.ref"); [ -n "$m" ] && [ "$m" -ge $((TTL - 1)) ] && [ "$m" -le "$TTL" ] && echo ok || echo "max-age=$m")"
check_eq "row expires_at = last_seen_at + session_ttl after refresh" "$TTL" "$(col_diff "$SID1" expires_at last_seen_at)"
EXP_AFTER_REFRESH=$(sql "SELECT expires_at FROM sessions WHERE id = '$SID1';")

# Background polling (plain GETs) past the ORIGINAL expiry (t+10): alive thanks to
# the refresh, but these GETs must NOT push the expiry further.
for off in 6 8 11; do
    sleep_until "$T1" "$off"
    check_eq "poll GET at t+$(elapsed "$T1")s (refresh-slid expiry ~t+$((T1R - T1 + TTL))s) -> 200" "200" "$(api "$SID1")"
done
check_eq "polling GETs did not slide expires_at (unchanged since refresh)" "$EXP_AFTER_REFRESH" \
    "$(sql "SELECT expires_at FROM sessions WHERE id = '$SID1';")"
check_eq "polling GETs did record activity (last_seen_at moved past expiry - ttl)" "1" \
    "$(sql "SELECT julianday(last_seen_at) > julianday(expires_at) - $TTL / 86400.0 FROM sessions WHERE id = '$SID1';")"
sleep_until "$T1R" $((TTL + 2))
check_eq "idle > ttl since last refresh (t+$(elapsed "$T1")s) -> 401 despite polling" "401" "$(api "$SID1")"
check_eq "expired session row deleted on access" "0" "$(row_count "$SID1")"
check_eq "refresh cannot revive an idle-expired session -> 401" "401" "$(refresh "$SID1")"

# ---------------------------------------------------------------------------
section "2. Keep-alive by activity, capped by session_max_lifetime"
SID2=$(login s2); T2=$(date +%s)
if [ -n "$SID2" ]; then pass "second login issued a new session"; else fail "second login issued a new session"; fi
# Refresh every 4s; each refresh keeps the session alive past the previous ttl window.
alive=ok
for off in 4 8 12 16 20 24 27; do
    sleep_until "$T2" "$off"
    r=$(refresh "$SID2" "$WORK/s2.ref"); a=$(api "$SID2")
    [ "$r" = "200" ] && [ "$a" = "200" ] || alive="t+$off refresh=$r get=$a"
done
check_eq "active session (refresh every 4s) alive at t+27s, well past ttl=${TTL}s" "ok" "$alive"
check_eq "near the cap, expires_at is pinned to created_at + max_lifetime" "$MAX" "$(col_diff "$SID2" expires_at created_at)"
check_eq "near the cap, refreshed cookie Max-Age <= remaining lifetime" "ok" \
    "$(m=$(max_age "$WORK/s2.ref"); [ -n "$m" ] && [ "$m" -ge 1 ] && [ "$m" -le $((MAX - 27 + 1)) ] && echo ok || echo "max-age=$m")"
sleep_until "$T2" $((MAX + 2))
check_eq "refresh after max_lifetime (t+$(elapsed "$T2")s) -> 401" "401" "$(refresh "$SID2")"
check_eq "admin read after max_lifetime -> 401" "401" "$(api "$SID2")"
check_eq "capped session row deleted" "0" "$(row_count "$SID2")"

# ---------------------------------------------------------------------------
section "3. Logout revokes the session server-side"
SID3=$(login s3)
check_eq "fresh session works" "200" "$(api "$SID3")"
check_eq "logout without CSRF header/Origin -> 403" "403" \
    "$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Cookie: shieldoo_session=$SID3" "$GATE/auth/logout")"
LO=$(curl -sS -D "$WORK/s3.lo" -X POST -H "$CSRF_H" -H "Cookie: shieldoo_session=$SID3" "$GATE/auth/logout")
check_eq "logout -> status logged_out" "logged_out" "$(echo "$LO" | jq -r '.status // empty')"
check_eq "logout clears the cookie (Max-Age=0)" "0" "$(max_age "$WORK/s3.lo")"
LOURL=$(echo "$LO" | jq -r '.logout_url // empty')
case "$LOURL" in
    http://idp:8080/default/*id_token_hint=*) pass "RP-initiated logout_url points at IdP end_session with id_token_hint" ;;
    *) fail "RP-initiated logout_url points at IdP end_session with id_token_hint (got '${LOURL:0:80}')" ;;
esac
check_eq "session row deleted on logout" "0" "$(row_count "$SID3")"
check_eq "old cookie after logout -> 401 (admin read)" "401" "$(api "$SID3")"
check_eq "old cookie after logout -> 401 (refresh)" "401" "$(refresh "$SID3")"
check_eq "old cookie after logout -> 401 (userinfo)" "401" "$(api "$SID3" "$GATE/auth/userinfo")"

# ---------------------------------------------------------------------------
section "4. PATs minted by an operator session (proxy_auth + OIDC)"
# --max-time: a slow pypi.org must not eat the 10s idle TTL of the session below.
code() { curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "$@"; }
super_count() { sql "SELECT COUNT(*) FROM audit_log WHERE event_type = 'super_token_used';"; }
SID4=$(login s4)
SU_PRE=$(super_count)
if [ -n "$SID4" ]; then pass "operator login for the PAT flow"; else fail "operator login for the PAT flow"; fi
check_eq "proxy without credentials -> 401" "401" "$(code "$PROXY")"
check_eq "create PAT without CSRF header -> 403" "403" \
    "$(code -X POST -H "Cookie: shieldoo_session=$SID4" -H 'Content-Type: application/json' \
        -d '{"name":"e2e-no-csrf"}' "$GATE/api/v1/api-keys")"
PAT_RESP=$(curl -sS -w '\n%{http_code}' -X POST -H "$CSRF_H" -H "Cookie: shieldoo_session=$SID4" \
    -H 'Content-Type: application/json' -d '{"name":"e2e-oidc-pat"}' "$GATE/api/v1/api-keys")
check_eq "operator session creates a PAT -> 201" "201" "$(echo "$PAT_RESP" | tail -1)"
PAT=$(echo "$PAT_RESP" | sed '$d' | jq -r '.token // empty' 2>/dev/null)
PAT_ID=$(echo "$PAT_RESP" | sed '$d' | jq -r '.id // empty' 2>/dev/null)
check_eq "new PAT defaults to proxy:fetch and records the owner" "proxy:fetch|oidc-admin@e2e.test" \
    "$(echo "$PAT_RESP" | sed '$d' | jq -r '(.scopes | join(",")) + "|" + .owner_email' 2>/dev/null)"
if [ -n "$PAT" ]; then pass "create response carries the PAT"; else fail "create response carries the PAT"; fi
PAT_SHA=$(printf %s "$PAT" | sha256sum | cut -d' ' -f1)
check_eq "PAT row stores sha256(PAT)" "1" \
    "$(sql "SELECT COUNT(*) FROM api_keys WHERE id = ${PAT_ID:-0} AND key_hash = '$PAT_SHA';")"
check_eq "PAT row does not store the plaintext" "0" \
    "$(sql "SELECT COUNT(*) FROM api_keys WHERE key_hash = '$PAT';")"
check_eq "refresh the operator session before the upstream fetch -> 200" "200" "$(refresh "$SID4")"
check_eq "PAT on the PyPI proxy -> 200" "200" "$(code -u "e2e:$PAT" "$PROXY")"
check_eq "proxy:fetch PAT as Bearer on an admin read -> 403" "403" \
    "$(code -H "Authorization: Bearer $PAT" "$ADMIN_READ")"
check_eq "proxy:fetch PAT cannot mint keys -> 403" "403" \
    "$(code -X POST -H "Authorization: Bearer $PAT" -H 'Content-Type: application/json' \
        -d '{"name":"e2e-escalate"}' "$GATE/api/v1/api-keys")"
# Slide the 10s idle TTL again after the upstream fetch.
check_eq "refresh the operator session before the revoke -> 200" "200" "$(refresh "$SID4")"
check_eq "PAT is listed for the operator" "1" \
    "$(curl -sS -H "Cookie: shieldoo_session=$SID4" "$GATE/api/v1/api-keys" \
        | jq "[.[] | select(.id == ${PAT_ID:-0})] | length" 2>/dev/null)"
check_eq "operator revokes the PAT -> 204" "204" \
    "$(code -X DELETE -H "$CSRF_H" -H "Cookie: shieldoo_session=$SID4" "$GATE/api/v1/api-keys/${PAT_ID:-0}")"
check_eq "revoked PAT on the proxy -> 401" "401" "$(code -u "e2e:$PAT" "$PROXY")"
check_eq "revoked PAT as Bearer on an admin read -> 401" "401" \
    "$(code -H "Authorization: Bearer $PAT" "$ADMIN_READ")"

# Security invariant 6: every global-token authentication writes super_token_used.
SU0=$(super_count)
check_eq "PAT and session use wrote no super_token_used row" "$SU_PRE" "$SU0"
check_eq "global token on the PyPI proxy (Basic) -> 200" "200" "$(code -u "ci-bot:$GLOBAL_TOKEN" "$PROXY")"
SU1=$(super_count)
check_eq "Basic global-token use wrote one super_token_used row" "1" "$((SU1 - SU0))"
check_eq "global token as Bearer on an admin read -> 200" "200" \
    "$(code -H "Authorization: Bearer $GLOBAL_TOKEN" "$ADMIN_READ")"
SU2=$(super_count)
check_eq "Bearer global-token use wrote one super_token_used row" "1" "$((SU2 - SU1))"

echo
echo "RESULT: $PASS passed, $FAIL failed"
rm -rf "$WORK"
[ "$FAIL" -eq 0 ]
