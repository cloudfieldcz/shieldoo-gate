# ADR-024 — Admin UI session lifetime: activity refresh with an absolute cap

**Status:** Accepted
**Date:** 2026-12-16
**Related:** [ADR-011](ADR-011-auth-surface-hardening.md) (server-side sessions), issue #390

## Context

[ADR-011](ADR-011-auth-surface-hardening.md) moved admin UI sessions to an opaque,
server-side `sessions` row with an expiry (`auth.session_ttl`, default 15m). Only
`POST /auth/refresh` slides that expiry; `SessionStore.Validate` records `last_seen_at`
but keeps `expires_at`.

The UI never called `/auth/refresh`. Every session therefore ended exactly 15 minutes
after login, however active the operator was, and the next API call redirected to the
IdP. Operators had to sign in again many times a day.

Two goals pull against each other:

- An operator who is working must not be logged out.
- A session in an abandoned tab must still end, and no session may live forever (a
  stolen cookie should have a bounded useful life even if the victim keeps working).

## Decision

1. **The UI refreshes on real user activity.** `ui/src/api/sessionKeepAlive.ts`, mounted
   in `Layout`, listens for pointer, keyboard, wheel, scroll and touch events (capture
   phase, so inner scroll containers count) and calls `POST /auth/refresh` at most once
   per minute. A 401 goes through the shared axios interceptor (redirect to login). A
   404/405 means auth is disabled on the server, so the keep-alive stops.
2. **Plain authenticated requests do not slide the expiry.** `Validate` stays as it was.
   The UI polls some endpoints in the background (sidebar badge every 30s, settings,
   AI banner). If those slid the expiry, an open but idle tab would stay signed in until
   the absolute cap. Tying the slide to input events keeps "idle" meaning "nobody is at
   the keyboard".
3. **Absolute lifetime cap.** New `auth.session_max_lifetime` (default `12h`). Every
   expiry the store computes, at create and on refresh, is
   `min(now + session_ttl, created_at + session_max_lifetime)`. Near the cap, refresh
   still answers 200 but cannot extend the session past it; at or after the cap both
   refresh and every other request get 401 and the UI starts a fresh login. The
   refreshed cookie `MaxAge` follows the new server-side expiry, so the browser drops
   the cookie at the same time.
   The cap is also enforced **on every read**, not only when `expires_at` is written:
   `Validate` and `Refresh` treat a session as expired at the earlier of the stored
   `expires_at` and `created_at + session_max_lifetime`, delete it, and answer 401. So
   a row stored before this ADR, or before an operator shortened
   `session_max_lifetime`, cannot outlive the configured cap. A still-live row with an
   over-long `expires_at` is clamped to the cap on its next request. That clamp is a
   conditional write (`expires_at = CASE WHEN expires_at > cap THEN cap ELSE expires_at
   END`): `Validate` only ever lowers the stored expiry, so it cannot write back the
   value it read over a `Refresh` that committed in between. The janitor sweep
   removes rows past either limit. `created_at` is `NOT NULL`; a row whose `created_at`
   is unusable (zero) fails closed and counts as expired.
4. **No schema change.** `sessions.created_at` (migration 038) is the anchor for the
   cap, so this works the same on SQLite and PostgreSQL.

### Defaults

- **Idle timeout `session_ttl` stays `15m`.** That is the low end of the common 15–30
  minute range for admin consoles. With activity refresh, 15 minutes is counted from the
  last input, not from login, so it no longer hurts an active operator. This is the
  admin plane of a security control (it can release quarantined artifacts), so we keep
  the shorter value.
- **Absolute lifetime `session_max_lifetime` defaults to `12h`.** That covers a long
  working day, so an active operator signs in at most about once a day. Re-login is
  usually silent through the IdP SSO session, so a shorter cap would buy little.
  Logout still revokes a session immediately (ADR-011), so the cap only bounds how long
  a stolen cookie can stay useful. Operators who want a tighter bound can set e.g. `8h`.
- Validation rejects a `session_max_lifetime` shorter than `session_ttl` or not
  positive.

## Alternatives considered

- **Slide on every authenticated request (server-only).** Simplest code, but the UI's
  background polling would keep an idle tab alive until the cap. Rejected.
- **Raise `session_ttl` to hours.** Fixes the symptom, but removes the idle timeout.
  Rejected.
- **Refresh on a timer while the tab is visible.** A visible but unattended tab is the
  case the idle timeout exists for. Rejected.

## Consequences

- An active operator stays signed in for up to `session_max_lifetime` from login.
- Upgrading, or shortening `session_max_lifetime`, signs out every session older than
  the (new) cap on its next request.
- An idle session (closed tab, or an open tab nobody touches) ends `session_ttl` after
  the last input, give or take the one-minute refresh throttle.
- At most one `/auth/refresh` call per minute per active tab; each is one `UPDATE` on
  `sessions`, the same write `Validate` already does on every request.
- Returning to a tab after the session expired: the first interaction (or the next
  background poll) gets 401 and the browser goes to the IdP login.
- `POST /auth/refresh` keeps its contract; its OpenAPI description now mentions the cap.
