# New-CRITICAL Vulnerability Notifications

When the scheduled rescan finds a **new CRITICAL** finding in a component, Shieldoo Gate
e-mails the recipients configured for the component's project. HIGH and lower severities
are not mailed. The feature is part of the [vulnerability scan](vulnerability-scan.md)
pipeline and is off by default. How a finding becomes CRITICAL (CVSS v3/v4 vectors, OSV
`database_specific.severity`, Trivy labels) is described in
[Finding severity](vulnerability-scan.md#finding-severity).

## What triggers a message

A message is built after every [manifest rescan](vulnerability-scan.md#background-schedulers)
sweep (`vuln_scan.rescan.interval`, default `6h`). The notifier looks at finished
`scan_runs` rows that:

- have `trigger = 'rescan'` (CI uploads and manual rescans are not mailed: someone is
  already looking at those),
- have `new_critical_count > 0` (computed by the [scan delta](vulnerability-scan.md#scan-delta-and-alerting)),
- started within the last 7 days, and
- were not handled before (no row in `scan_run_notifications`).

Runs are grouped by project. **One message per project per cycle** lists every new
CRITICAL finding of every component in that project: component, package, version, CVE,
fixed version (when known), a link to the component page and a link to the project page.

Before mailing, the notifier recomputes the delta for each run and drops findings covered
by a currently active [CVE ignore](vulnerability-scan.md#cve-suppression-scope). An ignore
created after the scan finished but before the message went out still prevents the mail.
An ignore past its `expires_at` does not, even before the hourly expiry sweep has revoked it
(see [Ignore expiry](vulnerability-scan.md#ignore-expiry)).

Nothing is sent when:

- the cycle produced no new CRITICAL finding,
- the project has no recipients, or
- every new finding is ignored.

## Recipients

Recipients are a per-project list of e-mail addresses, edited in the admin UI
(**Projects → project → Vulnerabilities tab → E-mail notifications**) or through the API:

```http
GET /api/v1/projects/{id}/notification-recipients
PUT /api/v1/projects/{id}/notification-recipients
Content-Type: application/json

{"recipients": ["team@example.com", "oncall@example.com"]}
```

`PUT` replaces the whole list; an empty list turns notifications off for the project. The
response is the stored list plus `delivery_enabled`, which mirrors
`vuln_scan.notifications.enabled` so the UI can warn that the list is saved but nothing is
sent.

Validation (400 on failure, nothing is stored):

- each entry must be one bare address (`user@domain`): no display name, no comma-separated
  list, no line breaks, at most 254 characters;
- addresses are trimmed, lower-cased and de-duplicated;
- at most 20 recipients per project.

Permissions follow the other project settings: `GET` needs `admin:read`, `PUT` needs
`admin:write` (OIDC operator sessions hold both).

## Delivery guarantees

Each run is **claimed** in `scan_run_notifications` before the message is sent. The claim
is what makes the notifier idempotent:

- A second call of the same cycle, a scheduler restart, or a second replica finds the
  runs already claimed and sends nothing.
- If the SMTP send fails, the claim is released and the runs are retried in the next
  cycle. The error is logged at `ERROR`. This includes a send aborted by shutdown
  (`context.Canceled`): the release runs on a context detached from the cycle's
  cancellation (5 s timeout), so the claim does not outlive the aborted send.
- If the claim itself fails (for example a shutdown cancels the `INSERT`), the release
  also covers the run being claimed. The driver can report the cancellation after the
  server has already committed the row, and an orphaned claim would mean the run is never
  mailed. Deleting a row that does not exist is a no-op.
- A message counts as sent once the SMTP server accepts it (the `250` reply after
  `DATA`). A failure of the closing `QUIT` is logged at `DEBUG` and ignored, so a dropped
  connection after acceptance does not release the claim and mail the same findings twice.
  The `vuln_notification_sent` audit row is likewise written on a detached context, so a
  shutdown right after delivery still records it.
- If the process dies between the claim and the send, that message is lost (at-most-once).
  A duplicate security mail every time the gate restarts would be worse than a rare miss;
  the findings stay visible on the Vulnerabilities page.
- Runs of a project without recipients are claimed too, so adding recipients later does
  not replay old findings.
- Migration 042 marks every run that existed before the upgrade as handled, so the first
  cycle after an upgrade does not mail history.
- While `vuln_scan.notifications.enabled` is `false`, the same hook still runs after each
  rescan sweep and only marks the sweep's runs handled (nothing is sent). Turning delivery
  on later therefore mails only runs from sweeps after the switch, never findings from the
  time it was off (some of which a later run may already have resolved). A restart with
  delivery on does not mark anything: runs that were never mailed are still sent.
- Runs are claimed with `INSERT ... ON CONFLICT (scan_run_id) DO NOTHING`, so a claim
  that loses a race to another replica is a normal "already handled", not an error.
- With several replicas sweeping at the same time, the claims for one project's runs can
  be split between them, so that project can get **two messages in one cycle**, each
  listing part of the findings. No finding is ever mailed twice.

## Audit

| Event | When | Content |
|---|---|---|
| `vuln_notification_sent` | one message was sent | `project_id`; `metadata_json`: `recipient_count`, `finding_count`, `scan_run_ids`, `component_ids` |
| `notification_recipients_changed` | the recipient list changed through the API | `project_id`, `user_email` of the editor; `metadata_json`: `added`, `removed`, `total` |

Recipient addresses are personal data and are not written to the audit log. The
`notification_recipients_changed` rows show when and by whom the list changed.

## Configuration

```yaml
vuln_scan:
  enabled: true
  notifications:
    enabled: true
    ui_base_url: "https://gate.example.com"   # admin UI origin used for links

alerts:
  email:
    enabled: false          # the global digest can stay off
    host: "smtp.example.com"
    port: 587
    from: "shieldoo@example.com"
    username_env: "ALERT_EMAIL_USER"
    password_env: "ALERT_EMAIL_PASS"
```

The SMTP connection (`host`, `port`, `from`, credentials, `use_tls`, `tls_skip_verify`)
comes from `alerts.email`; `alerts.email.enabled` and `alerts.email.to` only govern the
global alert digest and are not needed here. Startup fails when notifications are enabled
without `alerts.email.host`, `alerts.email.from`, or an absolute `http(s)` `ui_base_url`.
See [Configuration](configuration.md#vulnerability-scan-push-from-ci-sboms).

## Code map

| Piece | Location |
|---|---|
| Recipient validation and store | `internal/notification/recipients.go` |
| Notifier (claim, delta, ignores, message) | `internal/notification/critical.go` |
| SMTP transport (shared with the alert digest) | `internal/alert/smtp.go` |
| Hook after the rescan sweep | `internal/scheduler/manifest_rescan.go` (`WithAfterCycle`) |
| API handlers | `internal/api/notification_recipients.go` |
| UI panel | `ui/src/components/ProjectNotificationRecipientsPanel.tsx` |
| Schema | migration `042_project_notification_recipients.sql` |

Out of scope for now: Microsoft Teams delivery and notices about overrides that expire soon.
