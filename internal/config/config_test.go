package config

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoad_FromYAML_ParsesAllSections(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	err := os.WriteFile(cfgPath, []byte(`
server:
  host: "127.0.0.1"
ports:
  pypi: 5000
  npm: 4873
  nuget: 5001
  docker: 5002
  admin: 8080
upstreams:
  pypi: "https://pypi.org"
  npm: "https://registry.npmjs.org"
  nuget: "https://api.nuget.org"
  docker:
    default_registry: "https://registry-1.docker.io"
    allowed_registries:
      - host: "ghcr.io"
        url: "https://ghcr.io"
cache:
  backend: "local"
  local:
    path: "/tmp/cache"
    max_size_gb: 10
  ttl:
    pypi: "168h"
    npm: "168h"
    nuget: "168h"
    docker: "720h"
database:
  backend: "sqlite"
  sqlite:
    path: "/tmp/gate.db"
scanners:
  parallel: true
  timeout: "60s"
  guarddog:
    enabled: true
    bridge_socket: "/tmp/shieldoo-bridge.sock"
  trivy:
    enabled: true
    binary: "trivy"
    cache_dir: "/tmp/trivy-cache"
  osv:
    enabled: true
    api_url: "https://api.osv.dev"
policy:
  block_if_verdict: "MALICIOUS"
  quarantine_if_verdict: "SUSPICIOUS"
  minimum_confidence: 0.7
  allowlist:
    - "pypi:litellm:==1.82.6"
threat_feed:
  enabled: true
  url: "https://feed.shieldoo.io/malicious-packages.json"
  refresh_interval: "1h"
log:
  level: "info"
  format: "json"
`), 0644)
	require.NoError(t, err)

	cfg, err := Load(cfgPath)
	require.NoError(t, err)

	assert.Equal(t, "127.0.0.1", cfg.Server.Host)
	assert.Equal(t, 5000, cfg.Ports.PyPI)
	assert.Equal(t, 4873, cfg.Ports.NPM)
	assert.Equal(t, 8080, cfg.Ports.Admin)
	assert.Equal(t, "https://pypi.org", cfg.Upstreams.PyPI.Default)
	assert.Equal(t, "local", cfg.Cache.Backend)
	assert.Equal(t, "/tmp/cache", cfg.Cache.Local.Path)
	assert.Equal(t, "sqlite", cfg.Database.Backend)
	assert.True(t, cfg.Scanners.Parallel)
	assert.Equal(t, "60s", cfg.Scanners.Timeout)
	assert.True(t, cfg.Scanners.GuardDog.Enabled)
	assert.InDelta(t, 0.7, float64(cfg.Policy.MinimumConfidence), 0.001)
	assert.Contains(t, cfg.Policy.Allowlist, "pypi:litellm:==1.82.6")
	assert.True(t, cfg.ThreatFeed.Enabled)
	assert.Equal(t, "info", cfg.Log.Level)
}

func TestLoad_EnvOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	err := os.WriteFile(cfgPath, []byte(`
server:
  host: "0.0.0.0"
ports:
  pypi: 5000
  npm: 4873
  nuget: 5001
  docker: 5002
  admin: 8080
cache:
  backend: "local"
  local:
    path: "/tmp/cache"
    max_size_gb: 10
database:
  backend: "sqlite"
  sqlite:
    path: "/tmp/gate.db"
log:
  level: "info"
  format: "json"
`), 0644)
	require.NoError(t, err)

	t.Setenv("SGW_LOG_LEVEL", "debug")

	cfg, err := Load(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, "debug", cfg.Log.Level)
}

func TestLoad_DockerUpstreamsMultiRegistry(t *testing.T) {
	yaml := `
server:
  host: "0.0.0.0"
ports:
  pypi: 5000
  npm: 4873
  nuget: 5001
  docker: 5002
  admin: 8080
upstreams:
  pypi: "https://pypi.org"
  npm: "https://registry.npmjs.org"
  nuget: "https://api.nuget.org"
  docker:
    default_registry: "https://registry-1.docker.io"
    allowed_registries:
      - host: "ghcr.io"
        url: "https://ghcr.io"
      - host: "quay.io"
        url: "https://quay.io"
    sync:
      enabled: true
      interval: "6h"
      rescan_interval: "24h"
      max_concurrent: 3
    push:
      enabled: true
cache:
  backend: "local"
  local:
    path: "/tmp/test-cache"
    max_size_gb: 1
database:
  backend: "sqlite"
  sqlite:
    path: ":memory:"
scanners:
  timeout: "30s"
policy:
  block_if_verdict: "MALICIOUS"
  quarantine_if_verdict: "SUSPICIOUS"
  minimum_confidence: 0.7
log:
  level: "info"
  format: "json"
`
	tmpFile := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(tmpFile, []byte(yaml), 0644))

	cfg, err := Load(tmpFile)
	require.NoError(t, err)

	assert.Equal(t, "https://registry-1.docker.io", cfg.Upstreams.Docker.DefaultRegistry)
	require.Len(t, cfg.Upstreams.Docker.AllowedRegistries, 2)
	assert.Equal(t, "ghcr.io", cfg.Upstreams.Docker.AllowedRegistries[0].Host)
	assert.Equal(t, "https://ghcr.io", cfg.Upstreams.Docker.AllowedRegistries[0].URL)
	assert.True(t, cfg.Upstreams.Docker.Sync.Enabled)
	assert.Equal(t, "6h", cfg.Upstreams.Docker.Sync.Interval)
	assert.Equal(t, 3, cfg.Upstreams.Docker.Sync.MaxConcurrent)
	assert.True(t, cfg.Upstreams.Docker.Push.Enabled)
}

func TestValidate_MissingCachePath_ReturnsError(t *testing.T) {
	cfg := &Config{
		Cache: CacheConfig{
			Backend: "local",
			Local:   LocalCacheConfig{Path: ""},
		},
		Database: DatabaseConfig{
			Backend: "sqlite",
			SQLite:  SQLiteConfig{Path: "/tmp/gate.db"},
		},
	}
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "cache.local.path")
}

func TestValidate_WebhookEnabledWithoutURL_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = ""
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "alerts.webhook.url is required")
}

func TestValidate_WebhookHTTPRejected_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = "http://example.com/hook"
	cfg.Alerts.Webhook.AllowInsecure = false
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "https://")
}

func TestValidate_WebhookHTTPAllowedWhenInsecure(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = "http://example.com/hook"
	cfg.Alerts.Webhook.AllowInsecure = true
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_WebhookHTTPS_NoError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Webhook.Enabled = true
	cfg.Alerts.Webhook.URL = "https://hooks.example.com/shieldoo"
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_SlackEnabledWithoutWebhookEnv_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Slack.Enabled = true
	cfg.Alerts.Slack.WebhookEnv = ""
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "alerts.slack.webhook_env is required")
}

func TestValidate_SlackEnabledWithWebhookEnv_NoError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Slack.Enabled = true
	cfg.Alerts.Slack.WebhookEnv = "SGW_SLACK_WEBHOOK_URL"
	t.Setenv("SGW_SLACK_WEBHOOK_URL", "https://hooks.slack.com/test")
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_EmailEnabledMissingHost_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Email.Enabled = true
	cfg.Alerts.Email.Host = ""
	cfg.Alerts.Email.From = "a@b.com"
	cfg.Alerts.Email.To = []string{"c@d.com"}
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "alerts.email requires")
}

func TestValidate_EmailEnabledMissingTo_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Email.Enabled = true
	cfg.Alerts.Email.Host = "smtp.example.com"
	cfg.Alerts.Email.From = "a@b.com"
	cfg.Alerts.Email.To = nil
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "alerts.email requires")
}

func TestValidate_EmailEnabledComplete_NoError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Alerts.Email.Enabled = true
	cfg.Alerts.Email.Host = "smtp.example.com"
	cfg.Alerts.Email.From = "a@b.com"
	cfg.Alerts.Email.To = []string{"c@d.com"}
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_DisabledAlertsSkipValidation(t *testing.T) {
	cfg := validBaseConfig()
	// All disabled by default — should pass even with empty URLs
	err := cfg.Validate()
	assert.NoError(t, err)
}

// validBaseConfig returns a Config that passes Validate() with all alerts disabled.
func validBaseConfig() *Config {
	return &Config{
		Cache: CacheConfig{
			Backend: "local",
			Local:   LocalCacheConfig{Path: "/tmp/cache"},
		},
		Database: DatabaseConfig{
			Backend: "sqlite",
			SQLite:  SQLiteConfig{Path: "/tmp/gate.db"},
		},
	}
}

func TestValidate_MissingSQLitePath_ReturnsError(t *testing.T) {
	cfg := &Config{
		Cache: CacheConfig{
			Backend: "local",
			Local:   LocalCacheConfig{Path: "/tmp/cache"},
		},
		Database: DatabaseConfig{
			Backend: "sqlite",
			SQLite:  SQLiteConfig{Path: ""},
		},
	}
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "database.sqlite.path")
}

func TestValidate_PostgresBackend_MissingDSN_ReturnsError(t *testing.T) {
	cfg := &Config{
		Cache: CacheConfig{
			Backend: "local",
			Local:   LocalCacheConfig{Path: "/tmp/cache"},
		},
		Database: DatabaseConfig{
			Backend:  "postgres",
			Postgres: PostgresConfig{DSN: ""},
		},
	}
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "database.postgres.dsn")
}

func TestValidate_PostgresBackend_WithDSN_NoError(t *testing.T) {
	cfg := &Config{
		Cache: CacheConfig{
			Backend: "local",
			Local:   LocalCacheConfig{Path: "/tmp/cache"},
		},
		Database: DatabaseConfig{
			Backend:  "postgres",
			Postgres: PostgresConfig{DSN: "postgres://user:pass@localhost/dbname"},
		},
	}
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestValidate_UnknownBackend_ReturnsError(t *testing.T) {
	cfg := &Config{
		Cache: CacheConfig{
			Backend: "local",
			Local:   LocalCacheConfig{Path: "/tmp/cache"},
		},
		Database: DatabaseConfig{
			Backend: "mysql",
		},
	}
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unknown database backend")
}

func TestValidate_EmptyBackend_DefaultsToSQLite(t *testing.T) {
	cfg := &Config{
		Cache: CacheConfig{
			Backend: "local",
			Local:   LocalCacheConfig{Path: "/tmp/cache"},
		},
		Database: DatabaseConfig{
			Backend: "",
			SQLite:  SQLiteConfig{Path: "/tmp/gate.db"},
		},
	}
	err := cfg.Validate()
	assert.NoError(t, err)
}

func TestLoad_ScanErrorPolicyDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`
cache:
  backend: "local"
  local:
    path: "/tmp/cache"
database:
  backend: "sqlite"
  sqlite:
    path: "/tmp/gate.db"
`), 0o644))

	cfg, err := Load(cfgPath)
	require.NoError(t, err)

	assert.Equal(t, "quarantine", cfg.Policy.OnScanError)
	assert.Equal(t, "30s", cfg.Policy.RetryAfter)
	assert.Equal(t, 3, cfg.Scanners.Retry.MaxAttempts)
	assert.Equal(t, "200ms", cfg.Scanners.Retry.Backoff)
}

func TestValidate_InvalidOnScanError_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Policy.OnScanError = "permit"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "policy.on_scan_error")
}

func TestValidate_InvalidScannerCriticality_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Scanners.Criticality = map[string]string{"guarddog": "mandatory"}

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "scanners.criticality.guarddog")
}

func TestValidate_InvalidScannerRetryBackoff_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Scanners.Retry.Backoff = "soon"

	err := cfg.Validate()

	require.Error(t, err)
	assert.Contains(t, err.Error(), "scanners.retry.backoff")
}

func TestLoad_PyPIBareString_DecodesToDefault(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`
upstreams:
  pypi: "https://pypi.org"
  npm: "https://registry.npmjs.org"
cache:
  backend: "local"
  local:
    path: "/tmp/cache"
database:
  backend: "sqlite"
  sqlite:
    path: "/tmp/gate.db"
`), 0o600))
	cfg, err := Load(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, "https://pypi.org", cfg.Upstreams.PyPI.Default)
	assert.Empty(t, cfg.Upstreams.PyPI.ExtraIndexes)
	assert.Equal(t, "https://registry.npmjs.org", cfg.Upstreams.NPM.Default)
}

func TestLoad_PyPIStructured_ParsesExtraIndexes(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`
upstreams:
  pypi:
    default: "https://pypi.org"
    extra_indexes:
      - name: "hexaly"
        url: "https://pip.hexaly.com/hexaly/"
cache:
  backend: "local"
  local:
    path: "/tmp/cache"
database:
  backend: "sqlite"
  sqlite:
    path: "/tmp/gate.db"
`), 0o600))
	cfg, err := Load(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, "https://pypi.org", cfg.Upstreams.PyPI.Default)
	require.Len(t, cfg.Upstreams.PyPI.ExtraIndexes, 1)
	assert.Equal(t, "hexaly", cfg.Upstreams.PyPI.ExtraIndexes[0].Name)
	assert.Equal(t, "https://pip.hexaly.com/hexaly/", cfg.Upstreams.PyPI.ExtraIndexes[0].URL)
}

// Regression: overriding viper's DecodeHook drops its built-in comma-slice hook.
// We re-add mapstructure.StringToSliceHookFunc(","); this proves an existing
// []string config field still decodes from BOTH a YAML list and a comma env var.
func TestLoad_StringSliceHook_StillWorksAfterDecodeHookOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`
upstreams:
  pypi: "https://pypi.org"
scanners:
  typosquat:
    combosquat_suffixes: ["-utils", "-helper"]
cache:
  backend: "local"
  local:
    path: "/tmp/cache"
database:
  backend: "sqlite"
  sqlite:
    path: "/tmp/gate.db"
`), 0o600))
	cfg, err := Load(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, []string{"-utils", "-helper"}, cfg.Scanners.Typosquat.CombosquatSuffixes)

	// Comma env override into the same []string field still splits.
	t.Setenv("SGW_SCANNERS_TYPOSQUAT_COMBOSQUAT_SUFFIXES", "-x,-y,-z")
	cfg2, err := Load(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, []string{"-x", "-y", "-z"}, cfg2.Scanners.Typosquat.CombosquatSuffixes)
}

func TestLoad_PyPIEnvOverride_PopulatesDefault(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`
upstreams:
  pypi: "https://pypi.org"
cache:
  backend: "local"
  local:
    path: "/tmp/cache"
database:
  backend: "sqlite"
  sqlite:
    path: "/tmp/gate.db"
`), 0o600))
	t.Setenv("SGW_UPSTREAMS_PYPI", "https://mirror.internal.example.com")
	cfg, err := Load(cfgPath)
	require.NoError(t, err)
	assert.Equal(t, "https://mirror.internal.example.com", cfg.Upstreams.PyPI.Default)
}

// threat_feed.enabled: true with no url used to start cleanly and leave two surfaces
// contradicting each other: main.go never builds a threatfeed.Client, so
// shieldoo_gate_threat_feed_enabled stays 0 ("feed off, nothing to alert on"), while
// ThreatFeedChecker is handed the raw flag and reports builtin-threat-feed permanently
// unhealthy on /api/v1/health.
func TestValidate_ThreatFeedEnabledWithoutURL_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.ThreatFeed.Enabled = true
	cfg.ThreatFeed.URL = ""
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "threat_feed.url is required")
}

func TestValidate_ThreatFeedEnabledWithBlankURL_ReturnsError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.ThreatFeed.Enabled = true
	cfg.ThreatFeed.URL = "   "
	err := cfg.Validate()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "threat_feed.url is required")
}

func TestValidate_ThreatFeedEnabledWithURL_NoError(t *testing.T) {
	cfg := validBaseConfig()
	cfg.ThreatFeed.Enabled = true
	cfg.ThreatFeed.URL = "https://feed.shieldoo.io/malicious-packages.json"
	assert.NoError(t, cfg.Validate())
}

func TestValidate_ThreatFeedDisabledWithoutURL_NoError(t *testing.T) {
	// The shipped default and the E2E shape: the feed is off, so its url is irrelevant.
	cfg := validBaseConfig()
	cfg.ThreatFeed.Enabled = false
	cfg.ThreatFeed.URL = ""
	assert.NoError(t, cfg.Validate())
}

func TestKnownEventTypes_CoverEveryModelEventType(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, "../model", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	require.NoError(t, err)
	n := 0
	for _, pkg := range pkgs {
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.CONST {
					continue
				}
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "EventType" {
						continue
					}
					for _, v := range vs.Values {
						lit, ok := v.(*ast.BasicLit)
						require.True(t, ok, "EventType constant must be a string literal")
						val, err := strconv.Unquote(lit.Value)
						require.NoError(t, err)
						n++
						require.True(t, knownEventTypes[val], "model.EventType %q missing from config knownEventTypes", val)
					}
				}
			}
		}
	}
	require.NotZero(t, n)
}
