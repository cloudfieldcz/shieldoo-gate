# Configuration

> Complete reference for `config.yaml` and environment variable overrides.

## Overview

Shieldoo Gate is configured via a YAML file (default: `config.yaml`, override with `-config` flag). All settings can also be overridden via environment variables with the `SGW_` prefix.

Configuration is loaded by `internal/config/config.go` using [Viper](https://github.com/spf13/viper).

## Full Configuration Reference

```yaml
# config.yaml — Shieldoo Gate v0.4

# ─── Server ────────────────────────────────────────────────────────
server:
  host: "0.0.0.0"             # Bind address for all listeners
  trusted_proxies: []         # CIDRs/IPs whose X-Forwarded-For/X-Real-IP are trusted for client IP
                              # resolution (audit + rate limiting). Empty = trust no proxy (use real peer).

# ─── Ports ─────────────────────────────────────────────────────────
# Each ecosystem adapter and the admin API run on separate ports
ports:
  pypi: 5000                   # PyPI PEP 503 proxy
  npm: 4873                    # npm registry proxy
  nuget: 5001                  # NuGet V3 proxy
  docker: 5002                 # Docker/OCI distribution proxy
  maven: 8085                  # Maven repository proxy
  rubygems: 8086               # RubyGems proxy
  gomod: 8087                  # Go module proxy (GOPROXY protocol)
  admin: 8080                  # Admin REST API + React UI

# ─── Upstreams ─────────────────────────────────────────────────────
# Upstream registries to proxy. Requests for packages are forwarded here.
upstreams:
  pypi: "https://pypi.org"
  npm: "https://registry.npmjs.org"
  nuget: "https://api.nuget.org"
  maven: "https://repo1.maven.org/maven2"  # Maven Central repository
  rubygems: "https://rubygems.org"         # RubyGems.org
  gomod: "https://proxy.golang.org"       # Go module proxy
  # Effective-POM parent-chain resolver for Maven license detection. Fetches
  # standalone .pom files and walks the parent chain to discover inherited
  # (rather than inline-declared) licenses.
  maven_resolver:
    enabled: true                # Resolve parent POM chain (default true)
    cache_size: 4096             # Resolved-POM LRU cache entries
    cache_ttl: "24h"             # Cached POM TTL
    max_depth: 5                 # Max parent-chain depth to walk
    fetch_timeout: "3s"          # Per-POM fetch timeout
    resolver_timeout: "5s"       # Total budget for one resolve operation
  docker:
    default_registry: "https://registry-1.docker.io"  # Default upstream for Docker Hub images
    allowed_registries:              # Non-default registries that clients can pull from
      - host: "ghcr.io"             # Registry hostname (matched against first path segment)
        url: "https://ghcr.io"      # Upstream URL to proxy to
      - host: "quay.io"
        url: "https://quay.io"
        auth:                        # Optional per-registry credentials
          type: "bearer"             # "bearer" or "basic"
          token_env: "QUAY_TOKEN"    # Env var name containing the token (NEVER stored in config)
    sync:
      enabled: true                  # Enable scheduled background sync (Phase 3)
      interval: "6h"                 # How often to sync repositories
      rescan_interval: "24h"         # How often to rescan synced images
      max_concurrent: 3              # Max concurrent sync workers
    push:
      enabled: false                 # Enable push support (Phase 2)

# ─── Cache ─────────────────────────────────────────────────────────
cache:
  backend: "local"             # "local" (default), "s3", "azure_blob", or "gcs"
  local:
    path: "/var/cache/shieldoo-gate"   # Directory for cached artifacts
    max_size_gb: 50                     # Maximum cache size (informational)
  s3:
    bucket: ""                         # S3 bucket name (required when backend is "s3")
    region: "us-east-1"                # AWS region (required unless endpoint is set)
    endpoint: ""                       # Custom endpoint for MinIO / S3-compatible
    prefix: ""                         # Optional key prefix
    force_path_style: false            # Set true for MinIO
    access_key_env: ""                 # Env var name for access key (optional)
    secret_key_env: ""                 # Env var name for secret key (optional)
  azure_blob:
    account_name: ""                   # Azure storage account name
    container_name: ""                 # Blob container name (required when backend is "azure_blob"); auto-created at startup if missing
    connection_string_env: ""          # Env var name for connection string (optional)
    prefix: ""                         # Optional key prefix for all blobs
  gcs:
    bucket: ""                         # GCS bucket name (required when backend is "gcs")
    credentials_file: ""               # Path to service account JSON (optional)
    prefix: ""                         # Optional key prefix for all objects
  ttl:                         # Per-ecosystem cache TTL
    pypi: "168h"               # 7 days
    npm: "168h"                # 7 days
    nuget: "168h"              # 7 days
    docker: "720h"             # 30 days

# ─── Database ──────────────────────────────────────────────────────
database:
  backend: "sqlite"            # "sqlite" (default) or "postgres"
  sqlite:
    path: "/var/lib/shieldoo-gate/gate.db"   # SQLite database file path
  postgres:
    # DSN should be provided via env var SGW_DATABASE_POSTGRES_DSN
    # to avoid committing credentials to version control.
    dsn: ""                    # Required when backend is "postgres"
    max_open_conns: 25         # Connection pool: max open connections
    max_idle_conns: 5          # Connection pool: max idle connections
    conn_max_lifetime: "5m"    # Connection pool: max connection lifetime

# ─── Scanners ──────────────────────────────────────────────────────
scanners:
  parallel: true               # Run scanners in parallel (recommended)
  timeout: "60s"               # Per-scan timeout for all scanners (engine outer cap)

  retry:                       # Bounded retry of retryable scanner errors (fail-closed handling, ADR-012)
    max_attempts: 3            # Retry attempts per scanner before giving up (>= 0; 0 disables retry)
    backoff: "200ms"           # Base backoff between attempts (must be a positive duration)

  # Per-scanner criticality. "required" → a failure fails closed per policy.on_scan_error;
  # "best_effort" → a failure is logged + counted, never escalates to MALICIOUS. Unlisted
  # scanners default to best_effort. WARNING: marking a scanner "required" that is not
  # registered/enabled causes a fatal startup error. (ADR-012, ADR-013)
  criticality: {}              # e.g. { guarddog: required, trivy: best_effort }

  guarddog:
    enabled: true              # Enable GuardDog behavioral scanner
    bridge_socket: "/tmp/shieldoo-bridge.sock"   # Unix socket path to Python bridge

  trivy:
    enabled: true              # Enable Trivy vulnerability scanner
    binary: "trivy"            # Path to trivy binary
    cache_dir: "/var/cache/trivy"   # Trivy's own vulnerability DB cache

  osv:
    enabled: true              # Enable OSV.dev vulnerability lookup
    api_url: "https://api.osv.dev"  # OSV API endpoint

  ai:
    enabled: false                   # Opt-in; requires AI_SCANNER_API_KEY env var
    provider: "azure_openai"         # "azure_openai" (default) or "openai"
    model: "gpt-6-luna"              # LLM model for analysis
    api_key_env: "AI_SCANNER_API_KEY" # Env var name holding the API key
    timeout: "45s"                   # gRPC call deadline to scanner-bridge (code default 45s). NOT the LLM
                                     # API-call timeout — the bridge's internal LLM timeout is a fixed 40s.
    max_input_tokens: 32000          # Max tokens sent to LLM
    bridge_socket: "/tmp/shieldoo-bridge.sock"  # Shared with GuardDog bridge
    azure_endpoint: ""               # Azure OpenAI endpoint URL
    azure_deployment: "gpt-6-luna"   # Azure deployment name
                                     # The bridge reads its own AI_SCANNER_* env vars (deployment,
                                     # AI_SCANNER_REASONING_EFFORT, ...), see docs/scanners.md#ai-scanner-llm-based-grpc-bridge

  sandbox:
    enabled: false                   # Disabled by default; requires Linux + gVisor (runsc)
    runtime_binary: "runsc"          # Path to gVisor runtime binary
    timeout: "30s"                   # Per-sandbox execution timeout
    network_policy: "none"           # "none" (no network) or "monitor" (DNS/HTTP logging)
    max_concurrent: 2                # Max concurrent sandbox executions

  typosquat:
    enabled: true                    # Enabled by default; no external dependencies
    top_packages_count: 5000         # Protect top N packages per ecosystem (max 10000)
    max_edit_distance: 2             # Flag names within this Levenshtein distance (1-3)
    internal_namespaces: []          # e.g. ["@mycompany/", "mycompany-"]
    combosquat_suffixes:             # Suffixes to check for combosquatting
      - "-utils"
      - "-helper"
      - "-lib"
      - "-dev"
      - "-tool"
      - "-sdk"
    allowlist: []                    # Package names to skip (false positive suppression)

  # AI-driven version diff scanner (v2.0+). Compares each new version against
  # the most recent CLEAN/SUSPICIOUS cached version via the scanner-bridge and
  # an LLM call (gpt-6-luna default). Replaces the v1.x heuristic — see
  # docs/scanners/version-diff.md and ADR-005.
  version_diff:
    enabled: false                      # opt-in; requires scanner-bridge with AI enabled
    mode: "shadow"                      # "shadow" (no policy effect) | "active"
    max_artifact_size_mb: 50            # skip diff for artifacts larger than this (compressed)
    max_extracted_size_mb: 50           # bridge: max aggregate bytes read across all members
    max_extracted_files: 5000           # bridge: max member count
    scanner_timeout: "55s"              # must be < scanners.timeout (engine outer cap, default 60s)
    bridge_socket: ""                   # empty -> reuse scanners.guarddog.bridge_socket
    allowlist: []                       # package names to skip (FP suppression)
    min_confidence: 0.6                 # SUSPICIOUS below this -> CLEAN with audit_log entry
    per_package_rate_limit: 10          # max LLM calls per package per hour; 0 = unlimited
    daily_cost_limit_usd: 5.0           # alerting / future hard-cap; soft signal in v2.0
    circuit_breaker_threshold: 5        # consecutive bridge errors trigger 60s degraded mode

  # Maintainer reputation & package risk scoring. Queries upstream registry APIs
  # for metadata (maintainer history, publication patterns, download counts) and
  # produces a composite risk score. Fail-open: metadata fetch errors never block.
  reputation:
    enabled: false                      # opt-in; queries upstream APIs for each new package
    cache_ttl: "24h"                    # cache metadata for this long before re-fetching
    cache_ttl_jitter: "2h"             # random jitter added to TTL (prevents thundering herd)
    timeout: "10s"                      # per-upstream-API request timeout
    rate_limit: 30                      # max upstream API requests per minute per ecosystem
    retention_days: 30                  # delete stale reputation entries older than this
    thresholds:
      suspicious: 0.5                   # score >= this → SUSPICIOUS verdict
      malicious: 0.8                    # score >= this (capped at SUSPICIOUS per convention)
    signals:
      # V1 signals
      package_age:
        enabled: true
        weight: 0.3                     # packages less than 30 days old
      low_downloads:
        enabled: true
        weight: 0.2                     # fewer than 100 downloads
      no_source_repo:
        enabled: true
        weight: 0.3                     # no source repository linked
      dormant_reactivation:
        enabled: true
        weight: 0.7                     # 12+ months inactive, then new version
      few_versions:
        enabled: true
        weight: 0.15                    # only 1 version published
      no_description:
        enabled: true
        weight: 0.1                     # no package description
      version_count_spike:
        enabled: true
        weight: 0.4                     # 10+ versions in 7 days
      ownership_change:
        enabled: true
        weight: 0.8                     # maintainer list changed recently
      # V2 signals
      yanked_versions:
        enabled: true
        weight: 0.6                     # previous versions were yanked/deleted
      unusual_versioning:
        enabled: true
        weight: 0.2                     # version numbers like 99.0.0 or 0.0.1
      maintainer_email_domain:
        enabled: true
        weight: 0.15                    # all maintainer emails use free providers
      first_publication:
        enabled: true
        weight: 0.25                    # maintainer has published only this package
      repo_mismatch:
        enabled: false                  # source repo name doesn't match package (requires tuning)
        weight: 0.4
      classifier_anomaly:
        enabled: false                  # package classifiers appear inconsistent (requires tuning)
        weight: 0.15

# ─── Policy ────────────────────────────────────────────────────────
policy:
  mode: ""                             # v1.2: "strict" (default) | "balanced" | "permissive"
  block_if_verdict: "MALICIOUS"        # Legacy knob — currently not consulted; MALICIOUS always blocks
  quarantine_if_verdict: "SUSPICIOUS"  # Legacy knob — ignored when mode is set; SUSPICIOUS handled by mode logic
  minimum_confidence: 0.7              # Scanner confidence threshold (aggregator)
  behavioral_minimum_confidence: 0.0   # Separate (lower) confidence floor for behavioral/sandbox scanners
  on_scan_error: "quarantine"          # Required-scanner failure handling: "quarantine" (default) | "block" | "fail_open"
  retry_after: "30s"                   # Retry-After hint sent to clients on transient SCAN_UNAVAILABLE (positive duration)
  ai_triage:                           # v1.2: AI-assisted triage for balanced mode
    enabled: false                     # Enable AI triage for MEDIUM severity
    timeout: "5s"                      # Per-call timeout (no retries on inline path)
    min_confidence: 0.7                # Triage decision trust threshold
    cache_ttl: "168h"                  # Cache TTL for triage decisions (7 days)
    rate_limit: 10                     # Max triage calls per minute
    circuit_breaker_threshold: 5       # Consecutive failures before cooldown
    circuit_breaker_cooldown: "60s"    # Cooldown period after circuit break
  allowlist:                           # Static allowlist (bypasses all scan checks)
    - "pypi:litellm:==1.82.6"         # Format: "ecosystem:name[:==version]"
  tag_mutability:                      # v1.1: upstream digest change detection
    enabled: true                     # Enable tag mutability detection
    action: "warn"                    # "quarantine" | "warn" | "block"
    exclude_tags:                     # Tags known to be mutable (skip checks)
      - "latest"
      - "nightly"
      - "dev"
    check_on_cache_hit: false         # Check on every cache hit (adds ~50-200ms latency)
  licenses:                            # v1.2: SPDX-based license policy (evaluated from the SBOM)
    enabled: false                     # When false, license evaluation is skipped entirely
    blocked: []                        # SPDX ids to always block, e.g. ["GPL-3.0-only", "AGPL-3.0-only"]
    warned: []                         # SPDX ids to allow but warn on
    allowed: []                        # If non-empty, switches to whitelist mode (only these allowed)
    unknown_action: "allow"            # Action for unknown/unparseable licenses: "allow" | "warn" | "block"
    on_sbom_error: "allow"             # Action when an artifact has no license data: "allow" | "warn" | "block".
                                       # Ignored by strict policies (non-empty `allowed` or unknown_action "block"):
                                       # they always block missing license data — see policy.md "Artifacts without license data"
    or_semantics: "any_allowed"        # For "A OR B" expressions: "any_allowed" | "all_allowed"

# ─── Threat Feed ───────────────────────────────────────────────────
threat_feed:
  enabled: true                       # Enable community threat feed
  url: "https://feed.shieldoo.io/malicious-packages.json"  # Feed URL — REQUIRED when enabled
  refresh_interval: "1h"             # How often to refresh the feed
# `enabled: true` with an empty `url` is REJECTED AT STARTUP. Without that check the
# gate starts and two surfaces then disagree: no refresh client is built, so
# shieldoo_gate_threat_feed_enabled reads 0 ("feed off, nothing to alert on"), while
# GET /api/v1/health reports builtin-threat-feed permanently unhealthy because the
# table it queries never fills — the deployment runs with the known-malicious-hash
# layer switched off while believing it is on. Set the url, or set `enabled: false`.

# ─── Rescan Scheduler (v1.1) ──────────────────────────────────────
# Processes only queued rescans (PENDING_SCAN status, e.g. set via
# POST /api/v1/artifacts/{id}/rescan). Automatic periodic rescans of
# CLEAN/SUSPICIOUS artifacts are not performed. A cycle runs at startup,
# every min(interval, 5m) and on every queued rescan, and processes at most
# 5 x batch_size due rows per cycle. A failed attempt (scanner outage, scan or
# cache error) is retried after min(interval, 5m), doubled per consecutive
# failure up to min(interval, 1h) (rescan_due_at, rescan_attempts).
# SCAN_UNAVAILABLE is audited once per row and outage. A row evicted from the cache is retried
# after the full interval: only a fresh fetch repairs it. A Maven/Go rescan reuses
# the licenses the adapter stored on fetch (effective POM, module zip).
# The AI scanner is excluded from rescans (deterministic for same content),
# except for an artifact that has no scanner result yet.
rescan:
  enabled: true                       # Enable the rescan scheduler
  interval: "24h"                     # How often the scheduler checks for pending rescans
  batch_size: 100                     # Artifacts selected per query; a cycle runs at most 5 queries
  max_concurrent: 5                   # Max parallel scans per cycle

# ─── Logging ───────────────────────────────────────────────────────
log:
  level: "info"                # debug | info | warn | error
  format: "json"               # json | text (text uses human-readable console output)
  file: ""                     # Optional: also write logs to this file path

# ─── Authentication (v1.1) ────────────────────────────────────────
# OIDC authentication for the admin API. When disabled (default),
# the admin API is fully open — suitable for development/testing.
# In production, set enabled: true and configure your OIDC provider.
# NOTE: Proxy endpoints can optionally be authenticated via proxy_auth (see below).
auth:
  enabled: false                       # Enable OIDC auth for admin API
  issuer_url: ""                       # OIDC provider URL (e.g. "https://accounts.google.com")
  client_id: ""                        # OAuth2 client ID from your OIDC provider
  client_secret_env: "SGW_OIDC_CLIENT_SECRET"  # Env var name holding client secret
  redirect_url: ""                     # MUST be https:// in production; validation rejects http unless cookie_insecure=true
  post_logout_redirect_url: ""         # RP-initiated logout target; MUST be registered in the IdP client's post-logout redirect URIs. Empty → "/". Only used when the provider advertises an end_session_endpoint
  scopes:                              # OIDC scopes to request
    - "openid"
    - "email"
    - "profile"
  session_ttl: "15m"                   # Admin UI idle timeout; the UI refreshes on user input (opaque server-side session; see ADR-011, ADR-024)
  session_max_lifetime: "12h"          # Absolute admin UI session lifetime from login; must be >= session_ttl. Checked on every request, so lowering it also ends existing sessions older than the new value (see ADR-024)
  cookie_insecure: false               # Local-HTTP-dev ONLY opt-out; default false → auth cookies are Secure
  allowed_origins: []                  # Optional CSRF Origin allowlist for cookie-auth mutations (empty = same-origin)

# ─── Alerts (v1.1) ────────────────────────────────────────────────
# Real-time notifications for security events.
# Each channel is independent — enable any combination.
# BLOCKED alerts are debounced: at most one alert per (artifact, project,
# reason) every 15 minutes per gate replica (adapter.BlockedAlertInterval), so
# CI retries against a quarantined package do not page once per request. Every
# refused request still writes its BLOCKED audit row.
# Secrets are NEVER stored in config; use *_env fields to reference
# environment variables that hold the actual secret value.
alerts:
  webhook:
    enabled: false
    url: "https://siem.example.com/api/events"  # Must be HTTPS (see allow_insecure)
    secret_env: "ALERT_WEBHOOK_SECRET"           # Env var for HMAC-SHA256 signing key
    allow_insecure: false                        # Set true to allow plain HTTP (dev only)
    on: []                                       # Event filter; empty = ALL events
    # Valid event types: every model.EventType constant (internal/model/audit.go; unknown values warn at startup), e.g.
    #   SERVED, BLOCKED, QUARANTINED, SCAN_UNAVAILABLE, RELEASED, SCANNED, OVERRIDE_CREATED,
    #   OVERRIDE_REVOKED, OVERRIDE_RENAMED, TAG_MUTATED, RESCAN_QUEUED, ALLOWED_WITH_WARNING, INTEGRITY_VIOLATION,
    #   ARTIFACT_DELETED, SERVED_UNDER_OVERRIDE, ARTIFACT_ID_MIGRATED, LICENSE_BLOCKED, LICENSE_WARNED, LICENSE_CHECK_SKIPPED,
    #   PROJECT_NOT_FOUND, PROJECT_DISABLED, SBOM_GENERATED, SCANNER_VERDICT_DOWNGRADED, api_key_scope_changed,
    #   api_key_renamed, api_key_regenerated, super_token_used, vuln_notification_sent,
    #   notification_recipients_changed, scan.new_critical, scan.new_high, scan.anomaly_detected,
    #   ignore.expired (full list: docs/data-model.md "Event types")

  slack:
    enabled: false
    webhook_env: "ALERT_SLACK_WEBHOOK"           # Env var for Slack incoming webhook URL
    on: ["BLOCKED", "QUARANTINED", "TAG_MUTATED"]  # Only high-priority events

  email:
    enabled: false
    host: "smtp.example.com"
    port: 587                                    # 587 (STARTTLS) or 465 (implicit TLS)
    from: "shieldoo@example.com"
    to:                                          # One or more recipient addresses
      - "security-team@example.com"
    username_env: "ALERT_EMAIL_USER"             # Env var for SMTP username
    password_env: "ALERT_EMAIL_PASS"             # Env var for SMTP password
    use_tls: false                               # Force implicit TLS (port 465)
    tls_skip_verify: false                       # Skip certificate validation (dev only)
    batch_interval: "30s"                        # Accumulate events before sending digest
    on: ["BLOCKED", "QUARANTINED"]               # Event filter
    # host/port/from/credentials/TLS are also used by vuln_scan.notifications
    # (per-project new-CRITICAL e-mail), even when enabled is false.

# ─── Public URLs ──────────────────────────────────────────────────
# Public-facing URLs for each ecosystem proxy. Displayed in the admin
# UI's Usage/Profile page instead of generic <host>:port placeholders.
# Useful when running behind a reverse proxy with dedicated hostnames.
# When empty (default), the UI falls back to <host>:port style.
public_urls:
  pypi: ""                         # e.g. "https://pypi.gate.example.com"
  npm: ""                          # e.g. "https://npm.gate.example.com"
  nuget: ""                        # e.g. "https://nuget.gate.example.com"
  docker: ""                       # e.g. "https://cr.gate.example.com"
  maven: ""                        # e.g. "https://maven.gate.example.com"
  rubygems: ""                     # e.g. "https://gems.gate.example.com"
  gomod: ""                        # e.g. "https://go.gate.example.com"

# ─── Proxy Authentication (v1.1) ─────────────────────────────────
# API key authentication for proxy endpoints (pip, npm, docker, etc.).
# When disabled (default), proxy endpoints are open — protected by
# network segmentation only. When enabled, all proxy requests must
# include a valid API key via HTTP Basic Auth.
# Keys are either per-user PATs (generated via admin API) or a global
# shared token from an environment variable.
proxy_auth:
  enabled: false                                 # Enable API key auth for proxy endpoints
  global_token_env: "SGW_PROXY_TOKEN"            # Env var holding a global shared token (optional)

# ─── Projects (v1.2) ──────────────────────────────────────────────
# Project registry. The Basic-auth username maps to a project label, giving
# per-project audit trail and policy. See "Client Authentication" in
# docs/index.md and docs/policy.md.
projects:
  mode: "lazy"                 # "lazy" (auto-create unknown labels) | "strict" (reject unknown labels)
  default_label: "default"     # Fallback project for an empty Basic-auth username
  label_regex: ""              # Optional custom validation regex for labels
  max_count: 1000              # Hard cap on total projects (0 = unlimited)
  lazy_create_rate: 10         # New projects per hour per identity (lazy mode)
  cache_size: 512              # Project-lookup LRU cache entries
  cache_ttl: "5m"              # Project-lookup LRU entry TTL (also how long other replicas may keep serving a just-disabled project)
  usage_flush_period: "30s"    # Debounced per-project usage upsert interval
  bootstrap_labels: []         # Labels guaranteed to exist on startup (idempotent); required for strict-mode pre-provisioning

# ─── SBOM (v1.2) ──────────────────────────────────────────────────
# Per-project CycloneDX SBOM generation/storage. See docs/sbom.md.
sbom:
  enabled: false               # Enable SBOM generation
  format: "cyclonedx-json"     # Only supported format
  async_write: true            # Write the SBOM blob asynchronously off the request path
  ttl: "30d"                   # SBOM retention duration ("Nd" days or Go duration)

# ─── Vulnerability Scan (push-from-CI SBOMs, ADR-007) ─────────────
# Server-side ingestion pipeline driven by the `shdg` CLI. See the
# "Vulnerability Scan" section below for the full knob reference.
vuln_scan:
  enabled: false
  max_sbom_bytes: 524288000              # 500 MiB upload cap (413 on overflow)
  max_components: 500000                 # Max CycloneDX components per SBOM (422 on overflow)
  max_components_per_project: 200        # Per-project cap on components rows
  max_concurrent_scans: 4               # Parallel ScanService.Run goroutines
  stale_threshold: "720h"               # 30d — UI "stale" affordance
  rescan:
    interval: "6h"                      # Scheduled rescan cadence
    max_concurrent: 4
    timeout: "5m"
  stale_run_reaper:
    interval: "15m"                     # Stale-run sweep cadence (also runs once at startup)
    threshold: ""                       # Empty = max(4 x rescan.timeout, 1h); values below 1h clamped up
  retention:
    keep_n: 100                         # Most-recent successful runs kept per component
    interval: "1h"                      # Retention reaper cadence
    grace_period: "5m"
  scanners:
    osv:
      api_url: "https://api.osv.dev"
      chunk_size: 1000                  # Components per /v1/querybatch call
    trivy:
      binary_path: "trivy"
      use_server_mode: false            # v1.1
  alerts:
    aggregation_window: "5m"
    aggregation_min_events: 3
    ignore_expired_notify_creator: false
  rate_limit:
    uploads_per_hour: 60                # Per-PAT cap on POST .../scans
    ignores_per_hour: 30                # Per (token, component)
    ignores_global_per_hour: 200
    rescans_per_hour: 6                 # Per (token, component)
  notifications:                        # Per-project e-mail on new CRITICAL findings (docs/vuln-notifications.md)
    enabled: false                      # Needs alerts.email.host + from (SMTP); alerts.email.enabled may stay false
    ui_base_url: ""                     # Admin UI origin for links, e.g. https://gate.example.com (required when enabled)

# ─── AI Features (master flag, default OFF) ───────────────────────
# Optional AI surfaces for the vulnerability-scan feature. Independent of the
# scanner-side `scanners.ai`/`scanners.version_diff` blocks above.
ai_features:
  enabled: false
  ignore_reason_drafter:
    enabled: false
    daily_token_budget: 5000000
    max_draft_tokens: 200
    rate_limit_per_minute: 1
  anomaly_detection:
    enabled: false
    baseline_days: 30
    min_baseline_samples: 7
    sigma_threshold: 3.0
  azure_openai:
    endpoint: ""
    api_key_env: ""
    deployment: ""
    api_version: ""
```

## Multi-Upstream Indexes (v1.1)

Each non-Docker ecosystem upstream (`pypi`, `npm`, `nuget`, `maven`, `rubygems`, `gomod`)
accepts either a **bare string** (back-compat) or a **structured set**:

```yaml
upstreams:
  pypi:
    default: "https://pypi.org"          # ordered first
    extra_indexes:
      - name: "corp"                      # ^[a-z0-9-]+$ — used in artifact-ID namespacing (pypi__corp)
        url: "https://pkgs.internal.example.com"   # registry BASE — the gate appends /simple/
        packages: ["mycompany-*"]         # optional glob scope (omit = unscoped fallback)
        auth:
          type: "basic"                   # "bearer" | "basic"
          token_env: "SGW_CORP_INDEX_TOKEN"  # credential from env only — never plaintext
```

Key rules:

- **Bare string ≡ `{ default: "<url>" }`** — a decode hook makes the two forms identical, so existing configs keep working unchanged.
- **Standard going forward:** all committed configs (`docker/config.yaml`, `examples/deploy/config.yaml`, the production `.deploy/config.yaml`, and the Helm chart) use the structured `default:` form. This is shape-only — no behaviour change.
- **`url` is the registry BASE**, not the simple-index URL: the gate appends the PEP 503 `/simple/<pkg>/` path itself (same as `default`). Do **not** put `/simple/` in `url` — it would be doubled. An index must serve its simple API at `<url>/simple/`.
- **Resolution:** `default` first, then `extra_indexes` in order. When a `packages` glob matches, **only** the claiming scoped indexes are tried — a scoped-namespace miss is a hard 404, never a public fallback (dependency-confusion protection).
- **Production posture:** the prod config (`.deploy/`) and the Helm chart ship **no** `extra_indexes` — the gate is a transparent pull-through proxy. Adding a private index is a deliberate per-ecosystem opt-in.
- **Per-index auth** is read from `auth.token_env` (env var) only; credentials never appear in the config file or client requests.
- See [`config.example.yaml`](../config.example.yaml) for a fully annotated multi-index example, and `examples/python-private-index/` for an end-to-end walkthrough.

> A full design write-up + ADR-017 lands with the documentation phase (Phase 8); this section is the operational reference.

## Environment Variable Overrides

Every config key can be overridden via environment variables using the `SGW_` prefix (Viper `AutomaticEnv`). Nested keys use `_` as separator — so newer sections (`projects.*`, `sbom.*`, `vuln_scan.*`, `ai_features.*`, `upstreams.maven_resolver.*`, `scanners.retry.*`, `scanners.criticality.*`, `policy.on_scan_error`, `policy.licenses.*`) bind the same way even though they are not all listed below. The table is a representative subset of the most commonly overridden keys:

| Config Key | Environment Variable | Example |
|---|---|---|
| `server.host` | `SGW_SERVER_HOST` | `SGW_SERVER_HOST=127.0.0.1` |
| `ports.pypi` | `SGW_PORTS_PYPI` | `SGW_PORTS_PYPI=5050` |
| `upstreams.pypi` | `SGW_UPSTREAMS_PYPI` | `SGW_UPSTREAMS_PYPI=https://pypi.internal.com` |
| `cache.backend` | `SGW_CACHE_BACKEND` | `SGW_CACHE_BACKEND=s3` |
| `cache.local.path` | `SGW_CACHE_LOCAL_PATH` | `SGW_CACHE_LOCAL_PATH=/data/cache` |
| `cache.s3.bucket` | `SGW_CACHE_S3_BUCKET` | `SGW_CACHE_S3_BUCKET=shieldoo-cache` |
| `cache.s3.region` | `SGW_CACHE_S3_REGION` | `SGW_CACHE_S3_REGION=us-east-1` |
| `cache.s3.endpoint` | `SGW_CACHE_S3_ENDPOINT` | `SGW_CACHE_S3_ENDPOINT=http://minio:9000` |
| `cache.s3.prefix` | `SGW_CACHE_S3_PREFIX` | `SGW_CACHE_S3_PREFIX=artifacts` |
| `cache.s3.force_path_style` | `SGW_CACHE_S3_FORCE_PATH_STYLE` | `SGW_CACHE_S3_FORCE_PATH_STYLE=true` |
| `cache.azure_blob.account_name` | `SGW_CACHE_AZURE_BLOB_ACCOUNT_NAME` | `SGW_CACHE_AZURE_BLOB_ACCOUNT_NAME=myaccount` |
| `cache.azure_blob.container_name` | `SGW_CACHE_AZURE_BLOB_CONTAINER_NAME` | `SGW_CACHE_AZURE_BLOB_CONTAINER_NAME=shieldoo-cache` |
| `cache.azure_blob.connection_string_env` | `SGW_CACHE_AZURE_BLOB_CONNECTION_STRING_ENV` | `SGW_CACHE_AZURE_BLOB_CONNECTION_STRING_ENV=AZURE_CONN_STR` |
| `cache.azure_blob.prefix` | `SGW_CACHE_AZURE_BLOB_PREFIX` | `SGW_CACHE_AZURE_BLOB_PREFIX=artifacts` |
| `cache.gcs.bucket` | `SGW_CACHE_GCS_BUCKET` | `SGW_CACHE_GCS_BUCKET=shieldoo-cache` |
| `cache.gcs.credentials_file` | `SGW_CACHE_GCS_CREDENTIALS_FILE` | `SGW_CACHE_GCS_CREDENTIALS_FILE=/etc/gcs-key.json` |
| `cache.gcs.prefix` | `SGW_CACHE_GCS_PREFIX` | `SGW_CACHE_GCS_PREFIX=artifacts` |
| `database.backend` | `SGW_DATABASE_BACKEND` | `SGW_DATABASE_BACKEND=postgres` |
| `database.sqlite.path` | `SGW_DATABASE_SQLITE_PATH` | `SGW_DATABASE_SQLITE_PATH=/data/gate.db` |
| `database.postgres.dsn` | `SGW_DATABASE_POSTGRES_DSN` | `SGW_DATABASE_POSTGRES_DSN=postgres://user:pass@host/db` |
| `database.postgres.max_open_conns` | `SGW_DATABASE_POSTGRES_MAX_OPEN_CONNS` | `SGW_DATABASE_POSTGRES_MAX_OPEN_CONNS=50` |
| `scanners.timeout` | `SGW_SCANNERS_TIMEOUT` | `SGW_SCANNERS_TIMEOUT=120s` |
| `scanners.guarddog.enabled` | `SGW_SCANNERS_GUARDDOG_ENABLED` | `SGW_SCANNERS_GUARDDOG_ENABLED=false` |
| `scanners.guarddog.bridge_socket` | `SGW_SCANNERS_GUARDDOG_BRIDGE_SOCKET` | `SGW_SCANNERS_GUARDDOG_BRIDGE_SOCKET=/tmp/bridge.sock` |
| `scanners.trivy.enabled` | `SGW_SCANNERS_TRIVY_ENABLED` | `SGW_SCANNERS_TRIVY_ENABLED=false` |
| `scanners.osv.enabled` | `SGW_SCANNERS_OSV_ENABLED` | `SGW_SCANNERS_OSV_ENABLED=false` |
| `policy.mode` | `SGW_POLICY_MODE` | `SGW_POLICY_MODE=balanced` |
| `policy.block_if_verdict` | `SGW_POLICY_BLOCK_IF_VERDICT` | `SGW_POLICY_BLOCK_IF_VERDICT=MALICIOUS` |
| `policy.minimum_confidence` | `SGW_POLICY_MINIMUM_CONFIDENCE` | `SGW_POLICY_MINIMUM_CONFIDENCE=0.8` |
| `policy.ai_triage.enabled` | `SGW_POLICY_AI_TRIAGE_ENABLED` | `SGW_POLICY_AI_TRIAGE_ENABLED=true` |
| `policy.ai_triage.timeout` | `SGW_POLICY_AI_TRIAGE_TIMEOUT` | `SGW_POLICY_AI_TRIAGE_TIMEOUT=5s` |
| `policy.ai_triage.min_confidence` | `SGW_POLICY_AI_TRIAGE_MIN_CONFIDENCE` | `SGW_POLICY_AI_TRIAGE_MIN_CONFIDENCE=0.7` |
| `policy.ai_triage.cache_ttl` | `SGW_POLICY_AI_TRIAGE_CACHE_TTL` | `SGW_POLICY_AI_TRIAGE_CACHE_TTL=168h` |
| `policy.ai_triage.rate_limit` | `SGW_POLICY_AI_TRIAGE_RATE_LIMIT` | `SGW_POLICY_AI_TRIAGE_RATE_LIMIT=10` |
| `threat_feed.enabled` | `SGW_THREAT_FEED_ENABLED` | `SGW_THREAT_FEED_ENABLED=false` |
| `rescan.enabled` | `SGW_RESCAN_ENABLED` | `SGW_RESCAN_ENABLED=true` |
| `rescan.interval` | `SGW_RESCAN_INTERVAL` | `SGW_RESCAN_INTERVAL=12h` |
| `rescan.batch_size` | `SGW_RESCAN_BATCH_SIZE` | `SGW_RESCAN_BATCH_SIZE=50` |
| `rescan.max_concurrent` | `SGW_RESCAN_MAX_CONCURRENT` | `SGW_RESCAN_MAX_CONCURRENT=3` |
| `log.level` | `SGW_LOG_LEVEL` | `SGW_LOG_LEVEL=debug` |
| `log.format` | `SGW_LOG_FORMAT` | `SGW_LOG_FORMAT=text` |
| `alerts.webhook.enabled` | `SGW_ALERTS_WEBHOOK_ENABLED` | `SGW_ALERTS_WEBHOOK_ENABLED=true` |
| `alerts.webhook.url` | `SGW_ALERTS_WEBHOOK_URL` | `SGW_ALERTS_WEBHOOK_URL=https://siem.example.com/api/events` |
| `alerts.slack.enabled` | `SGW_ALERTS_SLACK_ENABLED` | `SGW_ALERTS_SLACK_ENABLED=true` |
| `alerts.email.enabled` | `SGW_ALERTS_EMAIL_ENABLED` | `SGW_ALERTS_EMAIL_ENABLED=true` |
| `auth.enabled` | `SGW_AUTH_ENABLED` | `SGW_AUTH_ENABLED=true` |
| `auth.issuer_url` | `SGW_AUTH_ISSUER_URL` | `SGW_AUTH_ISSUER_URL=https://accounts.google.com` |
| `auth.client_id` | `SGW_AUTH_CLIENT_ID` | `SGW_AUTH_CLIENT_ID=xxx.apps.googleusercontent.com` |
| `auth.client_secret_env` | `SGW_AUTH_CLIENT_SECRET_ENV` | `SGW_AUTH_CLIENT_SECRET_ENV=SGW_OIDC_CLIENT_SECRET` |
| `auth.redirect_url` | `SGW_AUTH_REDIRECT_URL` | `SGW_AUTH_REDIRECT_URL=https://gate.example.com:8080/auth/callback` |
| `public_urls.pypi` | `SGW_PUBLIC_URLS_PYPI` | `SGW_PUBLIC_URLS_PYPI=https://pypi.gate.example.com` |
| `public_urls.npm` | `SGW_PUBLIC_URLS_NPM` | `SGW_PUBLIC_URLS_NPM=https://npm.gate.example.com` |
| `public_urls.nuget` | `SGW_PUBLIC_URLS_NUGET` | `SGW_PUBLIC_URLS_NUGET=https://nuget.gate.example.com` |
| `public_urls.docker` | `SGW_PUBLIC_URLS_DOCKER` | `SGW_PUBLIC_URLS_DOCKER=https://cr.gate.example.com` |
| `public_urls.maven` | `SGW_PUBLIC_URLS_MAVEN` | `SGW_PUBLIC_URLS_MAVEN=https://maven.gate.example.com` |
| `public_urls.rubygems` | `SGW_PUBLIC_URLS_RUBYGEMS` | `SGW_PUBLIC_URLS_RUBYGEMS=https://gems.gate.example.com` |
| `public_urls.gomod` | `SGW_PUBLIC_URLS_GOMOD` | `SGW_PUBLIC_URLS_GOMOD=https://go.gate.example.com` |
| `proxy_auth.enabled` | `SGW_PROXY_AUTH_ENABLED` | `SGW_PROXY_AUTH_ENABLED=true` |
| `proxy_auth.global_token_env` | `SGW_PROXY_AUTH_GLOBAL_TOKEN_ENV` | `SGW_PROXY_AUTH_GLOBAL_TOKEN_ENV=MY_TOKEN` |
| `alerts.email.host` | `SGW_ALERTS_EMAIL_HOST` | `SGW_ALERTS_EMAIL_HOST=smtp.example.com` |

Environment variables take precedence over the YAML config file.

## Go Config Structs

The configuration is deserialized into Go structs defined in `internal/config/config.go`:

| Struct | Config Section | Key Fields |
|---|---|---|
| `Config` | root | Top-level container for all sections |
| `ServerConfig` | `server` | `Host`, `TrustedProxies` |
| `PortsConfig` | `ports` | `PyPI`, `NPM`, `NuGet`, `Docker`, `Maven`, `RubyGems`, `GoMod`, `Admin` |
| `UpstreamsConfig` | `upstreams` | `PyPI`, `NPM`, `NuGet`, `Docker` (struct), `Maven`, `MavenResolver`, `RubyGems`, `GoMod` |
| `MavenResolverConfig` | `upstreams.maven_resolver` | `Enabled`, `CacheSize`, `CacheTTL`, `MaxDepth`, `FetchTimeout`, `ResolverTimeout` |
| `DockerUpstreamConfig` | `upstreams.docker` | `DefaultRegistry`, `AllowedRegistries`, `Sync`, `Push` |
| `DockerRegistryEntry` | `upstreams.docker.allowed_registries[]` | `Host`, `URL`, `Auth` |
| `DockerRegistryAuth` | `...allowed_registries[].auth` | `Type`, `TokenEnv` |
| `DockerSyncConfig` | `upstreams.docker.sync` | `Enabled`, `Interval`, `RescanInterval`, `MaxConcurrent` |
| `DockerPushConfig` | `upstreams.docker.push` | `Enabled` |
| `CacheConfig` | `cache` | `Backend`, `Local`, `S3`, `AzureBlob`, `GCS`, `TTL` |
| `LocalCacheConfig` | `cache.local` | `Path`, `MaxSizeGB` |
| `S3CacheConfig` | `cache.s3` | `Bucket`, `Region`, `Endpoint`, `Prefix`, `ForcePathStyle`, `AccessKeyEnv`, `SecretKeyEnv` |
| `AzureBlobConfig` | `cache.azure_blob` | `AccountName`, `ContainerName`, `ConnectionStrEnv`, `Prefix` |
| `GCSCacheConfig` | `cache.gcs` | `Bucket`, `CredentialsFile`, `Prefix` |
| `TTLConfig` | `cache.ttl` | `PyPI`, `NPM`, `NuGet`, `Docker` |
| `DatabaseConfig` | `database` | `Backend`, `SQLite`, `Postgres` |
| `SQLiteConfig` | `database.sqlite` | `Path` |
| `PostgresConfig` | `database.postgres` | `DSN`, `MaxOpenConns`, `MaxIdleConns`, `ConnMaxLifetime` |
| `ScannersConfig` | `scanners` | `Parallel`, `Timeout`, `Retry`, `Criticality`, `GuardDog`, `Trivy`, `OSV`, `Sandbox`, `AI`, `Typosquat`, `VersionDiff`, `Reputation` |
| `ScannerRetryConfig` | `scanners.retry` | `MaxAttempts`, `Backoff` |
| `GuardDogConfig` | `scanners.guarddog` | `Enabled`, `BridgeSocket` |
| `TrivyConfig` | `scanners.trivy` | `Enabled`, `Binary`, `CacheDir` |
| `OSVConfig` | `scanners.osv` | `Enabled`, `APIURL` |
| `SandboxConfig` | `scanners.sandbox` | `Enabled`, `RuntimeBinary`, `Timeout`, `NetworkPolicy`, `MaxConcurrent` |
| `AIConfig` | `scanners.ai` | `Enabled`, `Provider`, `Model`, `APIKeyEnv`, `Timeout`, `MaxInputTokens`, `BridgeSocket`, `AzureEndpoint`, `AzureDeployment` |
| `TyposquatConfig` | `scanners.typosquat` | `Enabled`, `TopPackagesCount`, `MaxEditDistance`, `InternalNamespaces`, `CombosquatSuffixes`, `Allowlist`, `PersistDedupWindowSeconds` |
| `VersionDiffConfig` | `scanners.version_diff` | `Enabled`, `Mode`, `MaxArtifactSizeMB`, `MaxExtractedSizeMB`, `MaxExtractedFiles`, `ScannerTimeout`, `BridgeSocket`, `Allowlist`, `MinConfidence`, `PerPackageRateLimit`, `DailyCostLimitUSD`, `CircuitBreakerThreshold` |
| `ReputationConfig` | `scanners.reputation` | `Enabled`, `CacheTTL`, `CacheTTLJitter`, `Timeout`, `RateLimit`, `RetentionDays`, `Thresholds`, `Signals` |
| `PolicyConfig` | `policy` | `Mode`, `BlockIfVerdict`, `QuarantineIfVerdict`, `MinimumConfidence`, `BehavioralMinimumConfidence`, `OnScanError`, `RetryAfter`, `AITriage`, `Allowlist`, `TagMutability`, `Licenses` |
| `LicensePolicyConfig` | `policy.licenses` | `Enabled`, `Blocked`, `Warned`, `Allowed`, `UnknownAction`, `OnSBOMError`, `OrSemantics` |
| `AITriageConfig` | `policy.ai_triage` | `Enabled`, `Timeout`, `MinConfidence`, `CacheTTL`, `RateLimit`, `CircuitBreakerThreshold`, `CircuitBreakerCooldown` |
| `TagMutabilityConfig` | `policy.tag_mutability` | `Enabled`, `Action`, `ExcludeTags`, `CheckOnCacheHit` |
| `ThreatFeedConfig` | `threat_feed` | `Enabled`, `URL`, `RefreshInterval` |
| `RescanConfig` | `rescan` | `Enabled`, `Interval`, `BatchSize`, `MaxConcurrent` |
| `LogConfig` | `log` | `Level`, `Format`, `File` |
| `AuthConfig` | `auth` | `Enabled`, `IssuerURL`, `ClientID`, `ClientSecretEnv`, `RedirectURL`, `PostLogoutRedirectURL`, `Scopes`, `SessionTTL`, `CookieInsecure`, `AllowedOrigins` |
| `PublicURLsConfig` | `public_urls` | `PyPI`, `NPM`, `NuGet`, `Docker`, `Maven`, `RubyGems`, `GoMod` |
| `ProxyAuthConfig` | `proxy_auth` | `Enabled`, `GlobalTokenEnv` |
| `ProjectsConfig` | `projects` | `Mode`, `DefaultLabel`, `LabelRegex`, `MaxCount`, `LazyCreateRate`, `CacheSize`, `CacheTTL`, `UsageFlushPeriod`, `BootstrapLabels` |
| `SBOMConfig` | `sbom` | `Enabled`, `Format`, `AsyncWrite`, `TTL` |
| `VulnScanConfig` | `vuln_scan` | `Enabled`, `MaxSBOMBytes`, `MaxComponents`, `MaxComponentsPerProject`, `MaxConcurrentScans`, `StaleThreshold`, `Rescan`, `Retention`, `StaleRunReaper`, `Scanners`, `Alerts`, `RateLimit`, `Notifications` |
| `VulnStaleRunReaperConfig` | `vuln_scan.stale_run_reaper` | `Interval`, `Threshold` |
| `VulnNotificationsConfig` | `vuln_scan.notifications` | `Enabled`, `UIBaseURL` |
| `AIFeaturesConfig` | `ai_features` | `Enabled`, `IgnoreReasonDrafter`, `AnomalyDetection`, `AzureOpenAI` |
| `AlertsConfig` | `alerts` | `Webhook`, `Slack`, `Email` |
| `WebhookAlertConfig` | `alerts.webhook` | `Enabled`, `URL`, `SecretEnv`, `AllowInsecure`, `On` |
| `SlackAlertConfig` | `alerts.slack` | `Enabled`, `WebhookEnv`, `On` |
| `EmailAlertConfig` | `alerts.email` | `Enabled`, `Host`, `Port`, `From`, `To`, `UsernameEnv`, `PasswordEnv`, `UseTLS`, `TLSSkipVerify`, `BatchInterval`, `On` |

## Validation

`Config.Validate()` checks required fields:

- When `cache.backend` is `local` (or empty), `cache.local.path` must be non-empty
- When `cache.backend` is `s3`, `cache.s3.bucket` must be non-empty, and `cache.s3.region` must be set unless a custom `cache.s3.endpoint` is provided
- When `cache.backend` is `azure_blob`, `cache.azure_blob.container_name` must be non-empty, and either `account_name` or `connection_string_env` must be set
- When `cache.backend` is `gcs`, `cache.gcs.bucket` must be non-empty
- Unknown `cache.backend` values are rejected
- When `database.backend` is `sqlite` (or empty), `database.sqlite.path` must be non-empty
- When `database.backend` is `postgres`, `database.postgres.dsn` must be non-empty
- Unknown `database.backend` values are rejected
- When `rescan.enabled` is `true`: `rescan.interval` must be a valid Go duration, `rescan.batch_size` >= 0, `rescan.max_concurrent` >= 0
- When `auth.enabled` is `true`: `auth.issuer_url` and `auth.client_id` must be non-empty
- When `vuln_scan.notifications.enabled` is `true`: `alerts.email.host` and `alerts.email.from` must be set (`alerts.email.enabled` may stay `false`), and `vuln_scan.notifications.ui_base_url` must be an absolute `http(s)` URL
- When `proxy_auth.enabled` is `true`: at least one auth method must be available — either `global_token_env` references a set env var, or `auth.enabled` is `true` (for PAT support via admin API). If neither is available, startup fails. When both `auth` and `proxy_auth` are enabled, users can generate Personal Access Tokens (PATs) from the **Profile** page in the admin UI (`/profile`).
- When `auth.enabled` is `true`: `auth.redirect_url`, if set, must use `https://` unless `auth.cookie_insecure=true` (local-HTTP-dev opt-out) — the session cookie is a credential and must not traverse cleartext. `auth.session_ttl`, if set, must be a valid Go duration. `auth.session_max_lifetime`, if set, must be a positive Go duration not shorter than `auth.session_ttl` (default `15m`). Session expiry is the earlier of the stored `expires_at` and `created_at + auth.session_max_lifetime`, evaluated on every request and refresh: lowering `session_max_lifetime` and restarting signs out every session older than the new value (401 on the next request or refresh, the row is deleted).
- **Admin API auth fails closed.** Scope enforcement is active whenever `auth` **or** `proxy_auth` is enabled; the admin API is open only in the fully unauthenticated dev mode (neither enabled). In proxy-auth-only mode, administer via the global token as `Authorization: Bearer <token>` (scope `*`). See [ADR-011](adr/ADR-011-auth-surface-hardening.md).
- **API-key management** requires the `keys:manage` scope (OIDC operator sessions have it); a key cannot be minted with scopes the caller does not hold. Keys can be renamed and their scopes changed later (`PATCH /api/v1/api-keys/{id}` or the pencil button on `/profile`) without changing the token: only newly added scopes must be held by the caller, removing a scope is always allowed, and revoked keys cannot be edited. Clients can send `expected_scopes` (the UI always does when changing scopes) to get a 409 instead of overwriting a scope change made elsewhere. The UI offers every scope except `keys:manage`, which can be granted or removed only through the API. A key's token can be regenerated (`POST /api/v1/api-keys/{id}/regenerate` or the regenerate button on `/profile`): the key keeps its name and scopes, the old token stops working immediately, and the new one is shown once. The caller must hold all scopes of the key. OIDC operator sessions hold the explicit `auth.operatorScopes` set — every defined scope (`admin:read`, `admin:write`, `keys:manage`, `proxy:fetch`, `scan:upload`) — so an interactive admin can mint a key of any scope from the UI, including the default `proxy:fetch` key. (The set is an explicit literal, not `*`, so a newly added scope is not silently granted to operators.)

## Rescan Scheduler (v1.1)

The rescan scheduler processes **manually triggered rescans only**. It is implemented in `internal/scheduler/rescan.go`.

When an admin triggers a rescan via `POST /api/v1/artifacts/{id}/rescan`, the artifact status is set to `PENDING_SCAN`. The scheduler picks up these artifacts on its next tick (default every 24 hours) and re-scans them with all applicable scanners **except the AI scanner** (whose results are deterministic for the same artifact content).

Automatic periodic rescans of `CLEAN` or `SUSPICIOUS` artifacts are not performed — only explicitly requested rescans are processed.

**Fail-open semantics:** Scanner errors preserve the current artifact status and never escalate to `QUARANTINED`.

**Retry and backoff:** A failed attempt (required-scanner outage, scan error, cache error) increments `artifact_status.rescan_attempts` and sets `rescan_due_at` to `min(interval, 5m)`, doubled per consecutive failure and capped at `min(interval, 1h)` (5m, 10m, 20m, 40m, 1h, 1h, … with the default 24h). A row therefore unblocks within about an hour after a long outage ends. `SCAN_UNAVAILABLE` is written on the first failed attempt of a row only, whichever path failed (required-scanner outage, scan-engine error, cache error), so a long outage does not flood the append-only audit log. A cache miss sets `rescan_due_at` one full `interval` ahead, because only a fresh fetch can repair it. A successful rescan, a manual rescan and a fresh fetch reset `rescan_attempts` to 0. One cycle processes at most `5 × batch_size` due rows; the rest wait for the next tick. Throughput is therefore capped at `5 × batch_size` rows per `min(interval, 5m)`: with the defaults (`batch_size: 100`, 24h interval) that is 500 rows per 5 minutes, so a backlog of 20,000 queued rows drains in about 3 hours 20 minutes. Raise `batch_size` to drain a large backlog faster, for example `batch_size: 400` for 2,000 rows per 5 minutes. An artifact row with an empty `sha256` (typosquat synthetic row, migration-048 legacy stub) vouches for no bytes, so a cached blob under its ID counts as a cache miss too, never as an `INTEGRITY VIOLATION`. On shutdown the cycle stops before the next row and the next batch. A cache read, scan or policy evaluation that the shutdown cuts off writes nothing: the row stays `PENDING_SCAN`, no attempt is counted, no `SCAN_UNAVAILABLE` is written, and the next start scans it again.

**Concurrency control:** Uses a semaphore to limit parallel scans to `max_concurrent`.

**Alerting integration:** When an artifact is reclassified as `QUARANTINED` during rescan, `WriteAuditLog` fires the alert hook automatically.

## S3 Cache Backend

When `cache.backend` is set to `"s3"`, artifacts are stored in an Amazon S3 bucket (or S3-compatible service like MinIO). This enables shared cache across multiple Shieldoo Gate instances for HA deployments.

### Object Key Layout

Objects are stored using the format `{prefix}/{ecosystem}/{name}/{version}/{sha256}`:

```
s3://my-bucket/
├── pypi/requests/2.31.0/a3cf1bc...
├── npm/lodash/4.17.21/def456...
├── docker/library__nginx/latest/ghi789...
└── nuget/Newtonsoft.Json/13.0.3/jkl012...
```

Every key segment comes from the artifact ID, split on `:` with one key level
per segment (`ecosystem:name:version[:...]`), the same way reads, deletes and
listing derive it. A longer ID therefore nests under a shorter one
(`pypi:cffi:2.0.0:<wheel>` lands below `pypi/cffi/2.0.0/`), so a read or delete
of an ID only touches objects **directly** under its prefix
(`{prefix}/{segments}/{sha256}`); deeper keys belong to the longer IDs and are
never returned or deleted for the shorter one. The S3, Azure Blob and GCS
backends list with delimiter `/` (one hierarchy level per call) and re-check
every returned key. An ID holds at most one object: after a successful upload,
`Put` deletes the ID's other direct objects (an older content under another
`{sha256}`), the same as the local backend. Otherwise a changed content (a
Docker tag moved by sync) would leave two objects, and `Get`, which returns the
first one, could serve the old content against the new recorded SHA-256 (#416).
The artifact lock that serialises writes of one ID is per replica. On a
multi-replica deployment two replicas can write the same ID at the same moment
and each delete the other's object; the next request is then a cache miss, or,
when the two contents differ, a cache hit that fails the integrity check (see
[Upgrade notes](deployment.md#docker-pull-through-artifact-ids-415)). A Maven ID
`maven:group:artifact:version` lands at
`maven/{group}/{artifact}/{version}/{sha256}` (for example
`maven/org.slf4j/slf4j-api/2.0.13/…`); a non-default Maven index uses
`maven__{index}/…`. An ID with an empty segment or a `.` / `..` path element is
rejected.

Inside a segment, `%` is written as `%25` and `/` as `%2f`
(`cache.ObjectKeySegments`), so every `/` in a key separates two ID segments and
the key is injective. A Go ID `go:github.com/google/uuid:v1.6.0` lands at
`go/github.com%2fgoogle%2fuuid/v1.6.0/{sha256}`. Without the escape a module
path spread over several key levels, and `go:a/b:v1`, `go:a:b/v1` and
`go:a:b:v1` shared one key (#423). Segments without `/` and `%` (every other
ecosystem) are unchanged. The Azure Blob, GCS and local backends derive keys from the ID the
same way (the local backend uses its own directory layout, see
[Local Cache Storage Layout](#local-cache-storage-layout)).

Because the key comes from the ID and not from the package name, a few
ecosystems whose name differs from the ID's name segment also changed key when
this was introduced (#402) and now hit the cache, where before every request
re-downloaded and re-scanned: npm scoped packages (`npm/@scope/pkg/…` became
`npm/scope_pkg/…`, the ID's sanitised name) and Docker digest references
(`docker/{name}/sha256:{digest}/{digest}/…` became `docker/{name}/sha256/{digest}/…`). Objects written under the old keys are
never read again; see the upgrade notes in [deployment.md](deployment.md) for
the optional cleanup.

### Authentication

The S3 backend supports two authentication modes:

1. **Standard AWS credential chain** (default): Uses `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` environment variables, shared credentials file (`~/.aws/credentials`), or IAM instance/pod roles.

2. **Explicit env var references**: Set `access_key_env` and `secret_key_env` in config to reference environment variable names holding the credentials. Secrets are **never** stored in the config file.

### MinIO / S3-Compatible Services

```yaml
cache:
  backend: "s3"
  s3:
    bucket: "shieldoo-cache"
    endpoint: "http://minio:9000"
    force_path_style: true
    access_key_env: "MINIO_ACCESS_KEY"
    secret_key_env: "MINIO_SECRET_KEY"
```

### Integrity Verification

After every download from S3, the SHA256 hash of the downloaded content is verified against the hash stored in the object key. If the hash does not match, the file is rejected and a CRITICAL error is logged. This protects against compromised buckets, storage corruption, or man-in-the-middle attacks.

### Temp File Cleanup

The S3 `Get()` method downloads objects to temporary files. These temp files are automatically cleaned up 5 minutes after creation via a background goroutine.

### Stats Caching

`Stats()` results are cached in memory and refreshed at most every 5 minutes to avoid expensive S3 list operations.

## Azure Blob Storage Cache Backend

When `cache.backend` is set to `"azure_blob"`, artifacts are stored in an Azure Blob Storage container. This enables shared cache across multiple Shieldoo Gate instances deployed on Azure.

### Object Key Layout

Blobs use the same format as S3: `{prefix}/{ecosystem}/{name}/{version}/{sha256}`.

### Authentication

The Azure Blob backend supports two authentication modes:

1. **Connection string** (via env var): Set `connection_string_env` to the name of an environment variable holding the Azure Storage connection string. Secrets are **never** stored in the config file.

2. **DefaultAzureCredential** (managed identity): When no connection string is available, the SDK falls back to `DefaultAzureCredential`, which supports managed identity, Azure CLI, environment variables (`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`), and other standard mechanisms.

### Example Configuration

```yaml
cache:
  backend: "azure_blob"
  azure_blob:
    account_name: "myshieldoostorage"
    container_name: "shieldoo-cache"
    connection_string_env: "AZURE_STORAGE_CONNECTION_STRING"
    prefix: "artifacts"
```

### Integrity Verification

After every download from Azure Blob Storage, the SHA256 hash of the downloaded content is verified against the hash stored in the object key. If the hash does not match, the file is rejected and a CRITICAL error is logged.

### Temp File Cleanup

The Azure Blob `Get()` method downloads blobs to temporary files. These temp files are automatically cleaned up 5 minutes after creation via a background goroutine.

### Stats Caching

`Stats()` results are cached in memory and refreshed at most every 5 minutes to avoid expensive list operations.

## Google Cloud Storage (GCS) Cache Backend

When `cache.backend` is set to `"gcs"`, artifacts are stored in a Google Cloud Storage bucket. This enables shared cache across multiple Shieldoo Gate instances deployed on GCP.

### Object Key Layout

Objects use the same format as S3: `{prefix}/{ecosystem}/{name}/{version}/{sha256}`.

### Authentication

The GCS backend supports two authentication modes:

1. **Explicit credentials file**: Set `credentials_file` to the path of a service account JSON key file.

2. **Application Default Credentials** (default): When `credentials_file` is not set, the SDK uses `GOOGLE_APPLICATION_CREDENTIALS` environment variable, GCE metadata service, or workload identity.

### Example Configuration

```yaml
cache:
  backend: "gcs"
  gcs:
    bucket: "shieldoo-cache"
    credentials_file: "/etc/shieldoo/gcs-key.json"
    prefix: "artifacts"
```

### Integrity Verification

After every download from GCS, the SHA256 hash of the downloaded content is verified against the hash stored in the object key. If the hash does not match, the file is rejected and a CRITICAL error is logged.

### Temp File Cleanup

The GCS `Get()` method downloads objects to temporary files. These temp files are automatically cleaned up 5 minutes after creation via a background goroutine.

### Stats Caching

`Stats()` results are cached in memory and refreshed at most every 5 minutes to avoid expensive list operations.

## Local Cache Storage Layout

Artifacts are stored under the configured cache path, one directory level per
artifact ID segment:

```
/var/cache/shieldoo-gate/
├── pypi/                                       pypi:requests:2.32.3:<wheel>
│   └── requests/
│       └── 2.32.3/
│           └── requests-2.32.3-py3-none-any.whl/
│               └── artifact.tmp
├── npm/                                        npm:chalk:5.3.0
│   └── chalk/
│       └── 5.3.0/
│           └── artifact.tmp
├── go/                                         go:github.com/Azure/azure-sdk-for-go:v68.0.0+incompatible
│   └── github.com%2f%41zure%2fazure-sdk-for-go/
│       └── v68.0.0%2bincompatible/
│           └── artifact.tmp
└── docker/                                     docker:library_python:sha256:abc123...
    └── library_python/
        └── sha256/
            └── abc123.../
                └── artifact.json
```

Each `:`-separated segment of the artifact ID is one directory level and the
cached file sits directly inside the last one. The file is always named
`artifact` plus the extension of the adapter's download temp file (kept so the
served `Content-Type` does not change); the original package file name lives in
the database, not on disk. A re-`Put` of the same ID (for example a Docker tag
that moved to a new digest) atomically renames over `artifact[.ext]` and then
removes every other regular file in that directory, so one ID never holds two
candidate files. Deleting an artifact removes only the files in its own
directory; subdirectories of longer IDs nested below it stay.

Each segment is encoded into a single directory name
(`internal/cache/local/encoding.go`):

- `a-z`, `0-9`, `.`, `_` and `-` are kept as is;
- every other byte, including `/`, `+`, `%`, `@` and **uppercase letters**,
  becomes `%xx` (two lowercase hex digits). Go module paths
  (`github.com/rs/zerolog` → `github.com%2frs%2fzerolog`), Go
  `+incompatible` and PyPI `+local` versions therefore cache like any other ID.

An encoded name longer than 200 bytes (each escaped byte costs three, so a
long module path with uppercase letters can exceed the 255-byte file-name
limit) is replaced by `~` followed by the hex SHA-256 of the raw segment. `~`
is always escaped in the regular form, so the two forms cannot collide.

The encoding is injective (`%` is always escaped, so `+` and a literal `%2b`
never share a directory), produces no uppercase letters (IDs that differ only
by case stay apart on case-insensitive filesystems such as macOS or Windows
volumes) and never produces a path separator. Empty, `.` and `..` segments,
backslashes and control characters are rejected, so a crafted ID cannot leave
the cache root. `List` decodes directory names back to the exact ID, Go module
paths included; directories that are not canonical encodings (blob store
paths, old-layout directories with uppercase letters) and hashed `~` names are
skipped.

Windows reserved device names (`CON`, `NUL`, `COM1`, …) are not escaped: Linux
is the supported production platform for the local backend.

The object-store backends (S3, Azure Blob, GCS) keep `/` inside a segment as a
key level, so their diagnostic `List` cannot reconstruct Go module IDs exactly.
No production code path calls `List`; reads, writes and deletes are exact on
every backend.

Writes go to a temp file (`.tmp-*`, `.blob-tmp-*` for blobs) in the target
directory and are renamed into place. Reads and `List` ignore every name that
starts with `.`, so a half-written or crash-orphaned temp file is never served
or integrity-checked. At startup the gate removes temp files older than one
hour in the background.

If a cache write fails, the adapter logs a warning (`cache put failed`) and
still serves the scanned artifact; the next request re-downloads and re-scans it.

## Allowlist Format

Allowlist entries in `policy.allowlist` use this format:

```
{ecosystem}:{name}[:=={version}]
```

Examples:
- `pypi:litellm:==1.82.6` — Allow only version 1.82.6
- `npm:lodash` — Allow all versions of lodash
- `nuget:Newtonsoft.Json:==13.0.3` — Allow only version 13.0.3

## `shdg` CLI runtime

The [`shdg` CLI](cli/shdg.md) is a separate binary (`cmd/shdg`) configured
exclusively via environment variables — it does not read `config.yaml`. The
gate it talks to has its own server-side `vuln_scan` config block (see below).

| Env | Default | Notes |
|-----|---------|-------|
| `SHIELDOO_TOKEN` | — | PAT with the `scan:upload` scope, or the global super-token from `proxy_auth.global_token_env`. Required by `shdg scan`. |
| `SHIELDOO_URL` | — | Base URL of the gate (e.g. `https://gate.example.com`). Required by `shdg scan`. |
| `SHDG_CACHE_DIR` | `~/.cache/shdg` | Where the bundled Trivy v0.77.0 binary is cached after first download. The binary lives at `<dir>/trivy-0.77.0/trivy`. |

`SHIELDOO_TOKEN` is sent verbatim as `Authorization: Bearer ...` to both the
upload and polling endpoints. The CLI never persists it to disk.

## Vulnerability Scan (push-from-CI SBOMs)

`vuln_scan` configures the CycloneDX SBOM ingestion pipeline (ADR-007). When
`vuln_scan.enabled` is `true`, three things happen:

1. The admin port registers `/api/v1/vulnerabilities/...` reads.
2. A public `POST /api/v1/projects/{label}/components/{name}/scans` endpoint
   accepts CycloneDX 1.5+ JSON bodies authenticated by a PAT carrying the
   `scan:upload` scope.
3. Background goroutines start — manifest rescan scheduler, scan-run retention
   reaper, ignore-expiry watcher, orphan-blob sweeper.

Key knobs (defaults in `config.example.yaml`):

| Field | Default | Meaning |
|---|---|---|
| `max_sbom_bytes` | `524288000` (500 MiB) | Hard cap on SBOM upload body. Exceeding returns 413. Sized for `trivy image` SBOMs (multi-language fat images can exceed tens of MiB). Memory implication: at default burst=10 concurrent uploads the worst-case RSS budget is 5 GiB; the Phase 3 scan-concurrency semaphore caps how many of those uploads scan in parallel. Tune downwards on resource-constrained gates. |
| `max_components` | `500000` | Max CycloneDX components per SBOM (structural validator). 422 on overflow. |
| `max_components_per_project` | `200` | Per-project cap on `components` rows. 422 on creation when full. |
| `max_concurrent_scans` | `4` | Cap on parallel `ScanService.Run` goroutines across upload + rescan paths. Excess invocations queue at the in-process semaphore (HTTP still returns 202 immediately). Sized for a single-instance gate; raise on resource-heavy deployments. Exposed as Prometheus gauge `shieldoo_gate_vuln_scan_in_flight`. |
| `stale_threshold` | `720h` (30d) | Rows older than this render with the red-tint "stale" affordance. |
| `rescan.interval` | `6h` | How often the scheduled rescan walks active components. |
| `rescan.max_concurrent` | `4` | Semaphore on concurrent rescan jobs. |
| `retention.keep_n` | `100` | Most-recent N successful runs kept per component (DB row + blob). |
| `scanners.osv.chunk_size` | `1000` | Components per `/v1/querybatch` call. |
| `scanners.trivy.binary_path` | `trivy` | Path to `trivy` binary; resolved against `PATH`. |
| `rate_limit.uploads_per_hour` | `60` | Per-PAT rate cap on `POST .../scans`. |
| `notifications.enabled` | `false` | E-mail each project's recipients about new CRITICAL findings after every scheduled rescan sweep. SMTP settings come from `alerts.email`. See [New-CRITICAL notifications](vuln-notifications.md). |
| `notifications.ui_base_url` | — | Admin UI origin used for links in the message. Required (absolute `http(s)` URL) when notifications are enabled. |

### AI features

`ai_features` is a separate top-level block, default off. When enabled it wires
in:

- **AnomalyDetector** (`anomaly_detection.*`) — 3σ baseline check on every
  successful scan run; persisted to the `anomalies` table; surfaced via
  `GET /api/v1/ai/anomalies` and the (planned) Screen 1 banner.
- **FixPathAnalyzer** — pure-SQL recommendation; no LLM calls. Always-on once
  `ai_features.enabled = true`.
- **IgnoreReasonDrafter** (`ignore_reason_drafter.*`) — Go-side stub today;
  the gRPC client is wired but the Python sidecar is a follow-up. Endpoint
  returns 503 until the bridge is in place.

`ai_features.azure_openai.*` is reserved for the drafter and unused until
the sidecar lands.

### Required scopes

The following routes enforce least-privilege scopes via `RequireScope`:

| Route | Scope | Notes |
|---|---|---|
| `POST /api/v1/projects/{label}/components/{name}/scans` | `scan:upload` | CI ingestion; PAT-Bearer only. |
| Admin reads — `GET`/`HEAD`/`OPTIONS` on `/api/v1/*` | `admin:read` | Derived from HTTP method. OIDC sessions get this implicitly. |
| Admin writes — `POST`/`PUT`/`PATCH`/`DELETE` on `/api/v1/*` | `admin:write` | Derived from HTTP method; `admin:write` implies `admin:read`. OIDC sessions get this implicitly. |
| Proxy Basic-auth (pip/npm/docker/…) | `proxy:fetch` | Default scope on new and legacy keys. |

Admin-API authorization is **method-based**: a single middleware on the
`/api/v1` group maps the HTTP verb to the required scope (`GET`/`HEAD`/`OPTIONS`
→ `admin:read`, everything else → `admin:write`). `admin:write` satisfies an
`admin:read` requirement; no other scope implies another (`proxy:fetch`,
`scan:upload`, and the admin scopes are independent least-privilege roles).
Insufficient scope returns `403 {"error":"forbidden","message":"missing scope …"}`.

The global super-token (`proxy_auth.global_token_env`) bypasses scope checks
(it carries the `*` wildcard). Both authentication paths — Basic-auth proxy
and Bearer-PAT admin — emit `super_token_used` audit rows when the global
token authenticates a request.

> **Breaking change (v1.2.0).** Scope enforcement is now wired on the proxy and
> admin APIs (previously only `scan:upload` was checked). The two enforcement
> points activate independently:
> - **Proxy `proxy:fetch`** — active whenever `proxy_auth.enabled` is true.
> - **Admin `admin:read`/`admin:write`** — active only when `auth.enabled`
>   (OIDC) is true. That is the only mode where the admin API authenticates
>   users and where PATs can be minted (the `/api/v1/api-keys` endpoints require
>   `proxy_auth` **and** `auth`). In no-auth or proxy-auth-only (global-token)
>   deployments the admin API behaves as before.
>
> After upgrade (OIDC-enabled deployments):
> - A `proxy:fetch`-only PAT can no longer perform admin actions (it gets 403).
> - A PAT without `proxy:fetch` can no longer pull packages through the proxy.
> - **Find affected tokens** before upgrading by inspecting the audit log for
>   admin-API activity keyed to a `pat:<hash>` identity that lacks an `admin:*`
>   scope.
> - **Remediate** by minting tokens with the right scopes: `proxy:fetch,admin:read`
>   for a puller+viewer, `admin:write` for a full operator (implies `admin:read`).
> - The global super-token and OIDC admin-UI sessions are unaffected.
