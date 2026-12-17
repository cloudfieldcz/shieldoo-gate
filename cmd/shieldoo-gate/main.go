// cmd/shieldoo-gate/main.go
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/docker"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/gomod"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/maven"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/npm"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/nuget"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/pypi"
	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter/rubygems"
	"github.com/cloudfieldcz/shieldoo-gate/internal/alert"
	"github.com/cloudfieldcz/shieldoo-gate/internal/api"
	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache"
	azureblobcache "github.com/cloudfieldcz/shieldoo-gate/internal/cache/azureblob"
	gcscache "github.com/cloudfieldcz/shieldoo-gate/internal/cache/gcs"
	"github.com/cloudfieldcz/shieldoo-gate/internal/cache/local"
	s3cache "github.com/cloudfieldcz/shieldoo-gate/internal/cache/s3"
	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
	"github.com/cloudfieldcz/shieldoo-gate/internal/license"
	"github.com/cloudfieldcz/shieldoo-gate/internal/maven/effectivepom"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/policy"
	"github.com/cloudfieldcz/shieldoo-gate/internal/project"
	"github.com/cloudfieldcz/shieldoo-gate/internal/sbom"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	aiscanner "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/ai"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/builtin"
	guarddog "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/guarddog"
	osvscanner "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/osv"
	reputationscanner "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/reputation"
	sandboxscanner "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/sandbox"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/tmpjanitor"
	trivyscanner "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/trivy"
	versiondiff "github.com/cloudfieldcz/shieldoo-gate/internal/scanner/versiondiff"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scheduler"
	"github.com/cloudfieldcz/shieldoo-gate/internal/threatfeed"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to configuration file")
	migratePushBlobs := flag.Bool("migrate-push-blobs", false, "migrate legacy /tmp push blobs to the durable backend, then exit")
	flag.Parse()

	// Load config
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to load config")
	}

	if err := cfg.Validate(); err != nil {
		log.Fatal().Err(err).Msg("invalid config")
	}

	// Setup logger
	level, err := zerolog.ParseLevel(cfg.Log.Level)
	if err != nil {
		level = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(level)

	var logWriter io.Writer = os.Stderr
	if cfg.Log.File != "" {
		f, err := os.OpenFile(cfg.Log.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			log.Fatal().Err(err).Str("path", cfg.Log.File).Msg("failed to open log file")
		}
		defer f.Close()
		logWriter = io.MultiWriter(os.Stderr, f)
	}
	if cfg.Log.Format == "text" {
		log.Logger = log.Output(zerolog.ConsoleWriter{
			Out:        logWriter,
			TimeFormat: "2006-01-02 15:04:05",
		})
	} else {
		log.Logger = log.Output(logWriter)
	}

	// Graceful-shutdown context. Created here, at the top of main, so every
	// background loop started below cancels on shutdown — the threat-feed refresh
	// loop used to be handed context.Background() because this pair was created 200+
	// lines further down, next to its first consumer. Its only hard constraint is
	// that it exists before setupVulnScan, which latches the vuln-scan schedulers
	// onto it.
	//
	// The deferred cancel is a backstop for an early return; the signal handler below
	// calls cancel() explicitly before anything is torn down, so background loops
	// always stop before the DB handle closes.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Init database
	db, err := config.InitDB(cfg.Database)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to initialize database")
	}
	defer db.Close()

	// Init cache store. The blob-store interface is implemented by the same
	// struct (local/s3/azureblob/gcs all satisfy both cache.CacheStore and
	// cache.BlobStore) so SBOM storage reuses the active backend.
	var (
		cacheStore cache.CacheStore
		blobStore  cache.BlobStore
	)
	switch cfg.Cache.Backend {
	case "s3":
		store, err := s3cache.NewS3CacheStore(cfg.Cache.S3)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to initialize S3 cache store")
		}
		cacheStore = store
		blobStore = store
	case "azure_blob":
		store, err := azureblobcache.NewAzureBlobStore(cfg.Cache.AzureBlob)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to initialize Azure Blob cache store")
		}
		cacheStore = store
		blobStore = store
	case "gcs":
		store, err := gcscache.NewGCSCacheStore(cfg.Cache.GCS)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to initialize GCS cache store")
		}
		cacheStore = store
		blobStore = store
	case "local", "":
		store, err := local.NewLocalCacheStore(cfg.Cache.Local.Path, cfg.Cache.Local.MaxSizeGB)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to initialize local cache store")
		}
		// Temp files orphaned by a crash mid-write are never served (Get
		// skips them) but cost disk; sweep them in the background.
		go func() {
			n, err := store.RemoveStaleTemps(time.Hour)
			if err != nil {
				log.Warn().Err(err).Msg("local cache: stale temp file sweep failed")
				return
			}
			if n > 0 {
				log.Info().Int("removed", n).Msg("local cache: removed stale temp files")
			}
		}()
		cacheStore = store
		blobStore = store
	default:
		log.Fatal().Str("backend", cfg.Cache.Backend).Msg("unknown cache backend")
	}

	// Durable-backend contract: Docker push blobs must NOT live under /tmp, or a
	// reboot/restart silently loses pushed images. Fail fast at startup rather than
	// discover the loss later.
	if cfg.Upstreams.Docker.Push.Enabled {
		if cfg.Cache.Backend == "local" || cfg.Cache.Backend == "" {
			if cfg.Cache.Local.Path == "" || pathUnderTemp(cfg.Cache.Local.Path) {
				log.Fatal().Msg("docker push is enabled but cache.local.path is unset or under /tmp; configure a persistent data dir or a remote backend")
			}
		}
	}

	// One-shot push-blob migration: move legacy /tmp blobs into the durable backend
	// and exit. Run by an operator once after deploying durable storage.
	legacyPushDir := filepath.Join(os.TempDir(), "shieldoo-gate-blobs")
	if *migratePushBlobs {
		dst := docker.NewBlobStore(blobStore, "docker-push")
		sum, err := docker.MigratePushBlobs(context.Background(), docker.MigrateConfig{
			LegacyDir: legacyPushDir,
			Dest:      dst,
		})
		if err != nil {
			log.Fatal().Err(err).Msg("push blob migration failed")
		}
		log.Info().Int("migrated", sum.Migrated).Int("failed", sum.Failed).
			Int64("bytes", sum.Bytes).Msg("push blob migration finished; exiting")
		if sum.Failed > 0 {
			os.Exit(1)
		}
		os.Exit(0)
	}
	// Normal startup: warn (do not migrate) if legacy data remains.
	if entries, err := os.ReadDir(filepath.Join(legacyPushDir, "blobs")); err == nil && len(entries) > 0 {
		log.Warn().Str("dir", legacyPushDir).
			Msg("legacy push blobs found in /tmp; run with -migrate-push-blobs to move them to durable storage")
	}

	// One-time backfill for docker_manifest_meta. Runs after cache init because
	// it reads cached manifest bodies. Idempotent + tracked in data_migrations,
	// so this is a no-op on every boot after the first successful run.
	if err := docker.RunManifestMetaBackfill(context.Background(), db, cacheStore); err != nil {
		log.Error().Err(err).Msg("docker_manifest_meta backfill failed; continuing — UI will show fallback sizes")
	}

	// Init scanners: 6 built-in scanners + optional typosquat
	scanners := []scanner.Scanner{
		builtin.NewHashVerifier(),
		builtin.NewInstallHookAnalyzer(),
		builtin.NewObfuscationDetector(),
		builtin.NewExfilDetector(),
		builtin.NewPTHInspector(),
		builtin.NewThreatFeedChecker(db, cfg.ThreatFeed.Enabled),
	}

	// Optional: GuardDog scanner. We retain the *GuardDogScanner reference so the
	// vuln-scan setup can reuse the same scanner-bridge connection for the
	// DraftIgnoreReason RPC (no second dial, no second auth handshake).
	var guardDog *guarddog.GuardDogScanner
	if cfg.Scanners.GuardDog.Enabled {
		gd, err := guarddog.NewGuardDogScanner(cfg.Scanners.GuardDog.BridgeSocket)
		if err != nil {
			log.Warn().Err(err).Msg("guarddog scanner disabled: failed to init")
		} else {
			scanners = append(scanners, gd)
			guardDog = gd
			log.Info().Str("socket", cfg.Scanners.GuardDog.BridgeSocket).Msg("guarddog scanner enabled")
		}
	}

	// Optional: Trivy scanner.
	// When sbom.enabled is true, Trivy runs in single-run CycloneDX mode
	// (vuln+license in one subprocess) so SBOMs are a free byproduct of
	// vulnerability scanning. Otherwise, fall back to legacy native JSON.
	if cfg.Scanners.Trivy.Enabled {
		timeout := parseDuration(cfg.Scanners.Timeout, 60*time.Second)
		var trivy *trivyscanner.TrivyScanner
		if cfg.SBOM.Enabled {
			trivy = trivyscanner.NewTrivyScannerWithSBOM(cfg.Scanners.Trivy.Binary, cfg.Scanners.Trivy.CacheDir, timeout)
			log.Info().Str("binary", cfg.Scanners.Trivy.Binary).Msg("trivy scanner enabled (CycloneDX SBOM mode)")
		} else {
			trivy = trivyscanner.NewTrivyScanner(cfg.Scanners.Trivy.Binary, cfg.Scanners.Trivy.CacheDir, timeout)
			log.Info().Str("binary", cfg.Scanners.Trivy.Binary).Msg("trivy scanner enabled (legacy vuln-only mode)")
		}
		scanners = append(scanners, trivy)
	}

	// Optional: OSV scanner
	if cfg.Scanners.OSV.Enabled {
		timeout := parseDuration(cfg.Scanners.Timeout, 60*time.Second)
		apiURL := cfg.Scanners.OSV.APIURL
		if apiURL == "" {
			apiURL = "https://api.osv.dev"
		}
		osv := osvscanner.NewOSVScanner(apiURL, timeout)
		scanners = append(scanners, osv)
		log.Info().Str("api_url", apiURL).Msg("osv scanner enabled")
	}

	// Optional: AI scanner (LLM-based, synchronous)
	if cfg.Scanners.AI.Enabled {
		aiCfg := aiscanner.AIConfig{
			Enabled:  true,
			Timeout:  parseDuration(cfg.Scanners.AI.Timeout, 15*time.Second),
			Socket:   cfg.Scanners.AI.BridgeSocket,
			Provider: cfg.Scanners.AI.Provider,
			Model:    cfg.Scanners.AI.Model,
		}
		if aiCfg.Socket == "" {
			aiCfg.Socket = cfg.Scanners.GuardDog.BridgeSocket // reuse same bridge socket
		}
		ai, err := aiscanner.NewAIScanner(aiCfg)
		if err != nil {
			log.Warn().Err(err).Msg("ai scanner disabled: failed to init")
		} else {
			scanners = append(scanners, ai)
			defer func() {
				if err := ai.Close(); err != nil {
					log.Warn().Err(err).Msg("ai scanner: close failed")
				}
			}()
			log.Info().Str("model", cfg.Scanners.AI.Model).Str("provider", cfg.Scanners.AI.Provider).Msg("ai scanner enabled")
		}
	}

	// Optional: Typosquatting detection scanner (built-in, enabled by default)
	if cfg.Scanners.Typosquat.Enabled {
		ts, err := builtin.NewTyposquatScanner(db, cfg.Scanners.Typosquat)
		if err != nil {
			log.Warn().Err(err).Msg("typosquat scanner disabled: failed to init")
		} else {
			scanners = append(scanners, ts)
			// Configure the per-process dedup window for synthetic-row writes
			// from PersistTyposquatBlock. Default 5 minutes when unset.
			dedupSecs := cfg.Scanners.Typosquat.PersistDedupWindowSeconds
			if dedupSecs == 0 {
				dedupSecs = 300
			}
			adapter.SetTyposquatPersistDedupWindow(time.Duration(dedupSecs) * time.Second)
			log.Info().Int("persist_dedup_window_seconds", dedupSecs).Msg("typosquat scanner enabled")
		}
	}

	// Optional: Reputation scanner (upstream metadata risk scoring)
	if cfg.Scanners.Reputation.Enabled {
		rep, err := reputationscanner.NewReputationScanner(db, cfg.Scanners.Reputation)
		if err != nil {
			log.Warn().Err(err).Msg("reputation scanner disabled: failed to init")
		} else {
			scanners = append(scanners, rep)
			log.Info().Msg("reputation scanner enabled")
		}
	}

	// Optional: Version diff scanner (compares new vs previous versions)
	if cfg.Scanners.VersionDiff.Enabled {
		if cfg.Scanners.VersionDiff.BridgeSocket == "" {
			cfg.Scanners.VersionDiff.BridgeSocket = cfg.Scanners.GuardDog.BridgeSocket // reuse same bridge socket
		}
		vd, err := versiondiff.NewVersionDiffScanner(db, cacheStore, cfg.Scanners.VersionDiff)
		if err != nil {
			log.Warn().Err(err).Msg("version-diff scanner disabled: failed to init")
		} else {
			scanners = append(scanners, vd)
			defer func() {
				if err := vd.Close(); err != nil {
					log.Warn().Err(err).Msg("version-diff scanner: close failed")
				}
			}()
			log.Info().Msg("version-diff scanner enabled")
		}
	}

	// Init scanner engine
	scanTimeout := parseDuration(cfg.Scanners.Timeout, 60*time.Second)
	scanErrorMode := scanErrorModeFromConfig(cfg.Policy.OnScanError)
	scannerCriticality := scannerCriticalityFromConfig(cfg.Scanners.Criticality)
	if err := validateScannerCriticality(scanners, scannerCriticality, scanErrorMode); err != nil {
		log.Fatal().Err(err).Msg("invalid scanner criticality configuration")
	}
	retryAttempts := cfg.Scanners.Retry.MaxAttempts
	if retryAttempts == 0 {
		retryAttempts = 3
	}
	retryBackoff := parseDuration(cfg.Scanners.Retry.Backoff, 200*time.Millisecond)
	scanEngine := scanner.NewEngine(
		scanners,
		scanTimeout,
		32,
		scanner.WithRetry(retryAttempts, retryBackoff),
		scanner.WithCriticality(scannerCriticality),
	)
	log.Info().Int("scanner_count", len(scanners)).Int64("max_concurrent_scans", 32).Msg("scanner engine initialized")

	// Optional: Sandbox scanner (async, runs outside the synchronous scan path)
	var sandboxScanner *sandboxscanner.SandboxScanner
	if cfg.Scanners.Sandbox.Enabled {
		sbCfg := sandboxscanner.SandboxConfig{
			Enabled:       cfg.Scanners.Sandbox.Enabled,
			RuntimeBinary: cfg.Scanners.Sandbox.RuntimeBinary,
			Timeout:       cfg.Scanners.Sandbox.Timeout,
			NetworkPolicy: cfg.Scanners.Sandbox.NetworkPolicy,
			MaxConcurrent: cfg.Scanners.Sandbox.MaxConcurrent,
		}
		sb, sbErr := sandboxscanner.NewSandboxScanner(sbCfg)
		if sbErr != nil {
			log.Warn().Err(sbErr).Msg("sandbox scanner unavailable, continuing without it")
		} else {
			sandboxScanner = sb
			sandboxScanner.CleanupOrphans()
			log.Info().Str("runtime", cfg.Scanners.Sandbox.RuntimeBinary).Msg("sandbox scanner enabled (async)")
		}
	}
	if sandboxScanner != nil {
		adapter.SetAsyncScanner(sandboxScanner)
	}

	// Init policy engine from config
	policyMode, err := policy.ParsePolicyMode(cfg.Policy.Mode)
	if err != nil {
		log.Fatal().Err(err).Msg("invalid policy mode")
	}
	if policyMode != policy.PolicyModeStrict {
		log.Info().Str("mode", policyMode.String()).Msg("policy mode configured")
	}
	// Init AI triage infrastructure if enabled.
	var engineOpts []policy.EngineOption
	if cfg.Policy.AITriage.Enabled {
		bridgeSocket := cfg.Scanners.GuardDog.BridgeSocket
		if bridgeSocket == "" {
			bridgeSocket = cfg.Scanners.AI.BridgeSocket
		}
		triageClient, triageCache, cb, rl, triageErr := policy.InitTriageInfra(
			cfg.Policy.AITriage, bridgeSocket, db)
		if triageErr != nil {
			log.Warn().Err(triageErr).Msg("AI triage initialization failed — balanced mode will degrade to quarantine")
		} else {
			if triageClient != nil {
				engineOpts = append(engineOpts, policy.WithTriageClient(triageClient))
			}
			if triageCache != nil {
				engineOpts = append(engineOpts, policy.WithTriageCache(triageCache))
			}
			if cb != nil {
				engineOpts = append(engineOpts, policy.WithCircuitBreaker(cb))
			}
			if rl != nil {
				engineOpts = append(engineOpts, policy.WithRateLimiter(rl))
			}
			cacheTTL, _ := time.ParseDuration(cfg.Policy.AITriage.CacheTTL)
			if cacheTTL > 0 {
				engineOpts = append(engineOpts, policy.WithCacheTTL(cacheTTL))
			}
			log.Info().Msg("AI triage infrastructure initialized")
		}
	}
	// License policy wiring (only if enabled and SBOM is enabled).
	var licenseResolver *license.Resolver
	if cfg.Policy.Licenses.Enabled && cfg.SBOM.Enabled {
		globalPolicy := license.Policy{
			Blocked:       cfg.Policy.Licenses.Blocked,
			Warned:        cfg.Policy.Licenses.Warned,
			Allowed:       cfg.Policy.Licenses.Allowed,
			UnknownAction: license.UnknownAction(orDefault(cfg.Policy.Licenses.UnknownAction, "allow")),
			OrSemantics:   license.OrSemantics(orDefault(cfg.Policy.Licenses.OrSemantics, "any_allowed")),
			Source:        "global",
		}
		licenseResolver = license.NewResolver(db, license.ResolverConfig{
			Global: globalPolicy,
		})
		onErr := license.Action(orDefault(cfg.Policy.Licenses.OnSBOMError, "allow"))
		engineOpts = append(engineOpts, policy.WithLicenseEvaluator(
			license.NewEvaluator(), licenseResolver, sbom.NewStorage(db, blobStore, cfg.Cache.Local.Path), onErr,
		))
		log.Info().
			Int("blocked", len(globalPolicy.Blocked)).
			Int("warned", len(globalPolicy.Warned)).
			Int("allowed", len(globalPolicy.Allowed)).
			Str("unknown_action", string(globalPolicy.UnknownAction)).
			Str("strict", fmt.Sprintf("%v", cfg.Projects.Mode == "strict")).
			Msg("license policy enabled")
	}

	policyEngine := policy.NewEngine(policy.EngineConfig{
		Mode:                        policyMode,
		BlockIfVerdict:              scanner.Verdict(cfg.Policy.BlockIfVerdict),
		QuarantineIfVerdict:         scanner.Verdict(cfg.Policy.QuarantineIfVerdict),
		MinimumConfidence:           cfg.Policy.MinimumConfidence,
		BehavioralMinimumConfidence: cfg.Policy.BehavioralMinimumConfidence,
		Allowlist:                   cfg.Policy.Allowlist,
		AITriage:                    cfg.Policy.AITriage,
		OnScanError:                 scanErrorMode,
		RetryAfter:                  parseDuration(cfg.Policy.RetryAfter, 30*time.Second),
		ScannerCriticality:          scannerCriticality,
	}, db, engineOpts...)

	// Init alerter from config.
	var alerterInstance alert.Alerter
	if cfg.Alerts.Webhook.Enabled || cfg.Alerts.Slack.Enabled || cfg.Alerts.Email.Enabled {
		var workers []alert.ChannelConfig
		if cfg.Alerts.Webhook.Enabled {
			secret := []byte(os.Getenv(cfg.Alerts.Webhook.SecretEnv))
			sender := alert.NewWebhookSender(cfg.Alerts.Webhook.URL, secret)
			var eventFilter []model.EventType
			for _, ev := range cfg.Alerts.Webhook.On {
				eventFilter = append(eventFilter, model.EventType(ev))
			}
			workers = append(workers, alert.ChannelConfig{
				Channel:     sender,
				EventFilter: eventFilter,
			})
		}
		// Slack and Email senders will be added in later tasks.
		alerterInstance = alert.NewMultiAlerter(workers)
	} else {
		alerterInstance = alert.NewMultiAlerter(nil) // no-op alerter
	}
	adapter.SetAlerter(alerterInstance)
	defer func() {
		if err := alerterInstance.Close(); err != nil {
			log.Error().Err(err).Msg("alerter shutdown error")
		}
	}()

	// Init threat feed client with periodic refresh (if enabled). The client is
	// hoisted out of the block so the admin API can reuse this one instance for
	// POST /api/v1/feed/refresh — a second Client would double-register the feed
	// as enabled and refresh on its own schedule.
	var feedClient *threatfeed.Client
	if cfg.ThreatFeed.Enabled && cfg.ThreatFeed.URL != "" {
		feedClient = threatfeed.NewClient(db, cfg.ThreatFeed.URL)
		refreshInterval := parseDuration(cfg.ThreatFeed.RefreshInterval, 1*time.Hour)

		// Initial refresh plus the periodic loop, in the background; refresh
		// errors are logged, not fatal. Client.Run owns the logging, the failure
		// escalation (WARN, rising to ERROR once the feed has been failing for a
		// while or is empty) and the enabled gauge — see internal/threatfeed. It
		// gets the graceful-shutdown ctx, so an in-flight refresh is cancelled on
		// SIGTERM rather than racing the DB handle closing.
		go feedClient.Run(ctx, refreshInterval)
		// Str, not Dur: no zerolog.DurationFieldUnit is set anywhere in this
		// repo, so Dur would print "interval":3.6e+06 bare milliseconds.
		log.Info().
			Str("url", cfg.ThreatFeed.URL).
			Str("interval", refreshInterval.String()).
			Msg("threat feed client started")
	}

	// Resolve upstream URLs with sensible defaults.
	// Phase 1: each ecosystem still uses only the default URL (DefaultOr) — behaviour
	// is identical to the previous single-string config. Later phases consume the
	// full UpstreamSet (extra_indexes) per ecosystem.
	mavenUpstream := cfg.Upstreams.Maven.DefaultOr("https://repo1.maven.org/maven2")
	// Init all 7 adapters
	tagMutCfg := cfg.Policy.TagMutability
	pypiAdapter := pypi.NewPyPIAdapter(db, cacheStore, scanEngine, policyEngine, cfg.Upstreams.PyPI, tagMutCfg)
	npmAdapter := npm.NewNPMAdapter(db, cacheStore, scanEngine, policyEngine, cfg.Upstreams.NPM, tagMutCfg)
	nugetAdapter := nuget.NewNuGetAdapter(db, cacheStore, scanEngine, policyEngine, cfg.Upstreams.NuGet, tagMutCfg)
	dockerAdapter := docker.NewDockerAdapter(db, cacheStore, blobStore, scanEngine, policyEngine, cfg.Upstreams.Docker)
	// Init effective-POM resolver for Maven license enrichment (if enabled).
	var pomResolver *effectivepom.Resolver
	if cfg.Upstreams.MavenResolver.Enabled {
		pomResolverCfg := effectivepom.Config{
			Enabled:   true,
			CacheSize: cfg.Upstreams.MavenResolver.CacheSize,
			MaxDepth:  cfg.Upstreams.MavenResolver.MaxDepth,
		}
		if d, err := time.ParseDuration(cfg.Upstreams.MavenResolver.CacheTTL); err == nil {
			pomResolverCfg.CacheTTL = d
		}
		if d, err := time.ParseDuration(cfg.Upstreams.MavenResolver.FetchTimeout); err == nil {
			pomResolverCfg.FetchTimeout = d
		}
		if d, err := time.ParseDuration(cfg.Upstreams.MavenResolver.ResolverTimeout); err == nil {
			pomResolverCfg.ResolverTimeout = d
		}
		pomResolver = effectivepom.NewResolver(mavenUpstream, adapter.NewRedirectSafeClient(5*time.Minute), pomResolverCfg)
		log.Info().Str("upstream", mavenUpstream).Msg("maven effective-POM resolver enabled")
	}
	mavenAdapter := maven.NewMavenAdapter(db, cacheStore, scanEngine, policyEngine, cfg.Upstreams.Maven, pomResolver)
	rubygemsAdapter := rubygems.NewRubyGemsAdapter(db, cacheStore, scanEngine, policyEngine, cfg.Upstreams.RubyGems)
	gomodAdapter := gomod.NewGoModAdapter(db, cacheStore, scanEngine, policyEngine, cfg.Upstreams.GoMod)

	// Init admin API server
	apiServer := api.NewServer(db, cacheStore, scanEngine, policyEngine)
	apiServer.SetDockerConfig(cfg.Upstreams.Docker)
	apiServer.SetPublicURLs(cfg.PublicURLs)
	apiServer.SetTrustedProxies(cfg.Server.TrustedProxies)
	apiServer.SetCSRFAllowedOrigins(cfg.Auth.AllowedOrigins)
	if feedClient != nil {
		// Same entry point the periodic loop calls, so a manual refresh logs,
		// escalates and moves the feed health metrics exactly like a scheduled
		// one.
		apiServer.SetFeedRefresher(feedClient.RefreshNow)
	}

	// Init OIDC authentication (if enabled).
	var oidcMw *auth.OIDCMiddleware
	var sessionStore *auth.SessionStore
	if cfg.Auth.Enabled {
		authCfg := auth.AuthConfig{
			Enabled:               true,
			IssuerURL:             cfg.Auth.IssuerURL,
			ClientID:              cfg.Auth.ClientID,
			ClientSecretEnv:       cfg.Auth.ClientSecretEnv,
			RedirectURL:           cfg.Auth.RedirectURL,
			PostLogoutRedirectURL: cfg.Auth.PostLogoutRedirectURL,
			Scopes:                cfg.Auth.Scopes,
			CookieInsecure:        cfg.Auth.CookieInsecure,
		}
		// Server-side session store: the cookie carries an opaque session ID, so
		// logout/expiry are enforced server-side and a captured cookie can be revoked.
		sessionStore = auth.NewSessionStore(db,
			parseDuration(cfg.Auth.SessionTTL, 15*time.Minute),
			parseDuration(cfg.Auth.SessionMaxLifetime, 12*time.Hour))
		oidcMw = auth.NewOIDCMiddleware(sessionStore)
		authHandlers, err := auth.NewAuthHandlers(authCfg, sessionStore)
		if err != nil {
			log.Fatal().Err(err).Msg("failed to initialize auth handlers")
		}
		apiServer.SetAuth(oidcMw, authHandlers)
		log.Info().Str("issuer", cfg.Auth.IssuerURL).Msg("OIDC authentication enabled for admin API")
	} else {
		log.Warn().Msg("Admin API is UNAUTHENTICATED. Set auth.enabled=true for production.")
	}

	// Init project registry service.
	projectCfg := project.Config{
		Mode:           project.Mode(cfg.Projects.Mode),
		DefaultLabel:   cfg.Projects.DefaultLabel,
		LabelRegex:     cfg.Projects.LabelRegex,
		MaxCount:       cfg.Projects.MaxCount,
		LazyCreateRate: cfg.Projects.LazyCreateRate,
		CacheSize:      cfg.Projects.CacheSize,
	}
	if cfg.Projects.CacheTTL != "" {
		if d, err := time.ParseDuration(cfg.Projects.CacheTTL); err == nil {
			projectCfg.CacheTTL = d
		}
	}
	if cfg.Projects.UsageFlushPeriod != "" {
		if d, err := time.ParseDuration(cfg.Projects.UsageFlushPeriod); err == nil {
			projectCfg.UsageFlushPeriod = d
		}
	}
	projectSvc, err := project.NewService(projectCfg, db)
	if err != nil {
		log.Fatal().Err(err).Msg("failed to initialize project service")
	}
	defer projectSvc.Stop()
	log.Info().Str("mode", string(projectCfg.Mode)).Msg("project registry initialized")

	// Idempotent bootstrap of well-known labels (config-driven). Required for
	// strict mode + ad-hoc clients (examples/, CI). Lazy mode would auto-create
	// these on first use anyway, but bootstrap also makes lazy deployments
	// discoverable in the admin UI before any traffic flows.
	for _, label := range cfg.Projects.BootstrapLabels {
		label = strings.TrimSpace(label)
		if label == "" {
			continue
		}
		if existing, err := projectSvc.GetByLabel(label); err == nil && existing != nil {
			continue // already present — leave its display_name/description alone
		}
		if _, err := projectSvc.Create(label, "", "Bootstrapped from config.yaml projects.bootstrap_labels"); err != nil {
			log.Warn().Err(err).Str("label", label).Msg("project bootstrap: create failed (continuing)")
			continue
		}
		log.Info().Str("label", label).Msg("project bootstrap: created")
	}

	// Expose project registry to admin API.
	apiServer.SetProjectService(projectSvc)
	if licenseResolver != nil {
		apiServer.SetLicenseResolver(licenseResolver)
		// Hydrate from DB if a runtime-mutable global policy row exists.
		// Missing row is not an error — YAML config stays in effect.
		if err := api.LoadGlobalLicensePolicyFromDB(db, licenseResolver, policyEngine); err != nil {
			log.Warn().Err(err).Msg("license: failed to hydrate global policy from DB, keeping YAML values")
		}
	}
	// Wire the project service into adapter base so audit + usage tracking
	// can read the project from request context.
	adapter.SetProjectService(projectSvc)

	// SBOM storage — uses the active blob backend. When sbom.enabled is false,
	// we skip this wiring entirely; the adapter helper + API endpoints become
	// no-ops.
	if cfg.SBOM.Enabled {
		cachePrefix := cfg.Cache.Local.Path
		sbomStore := sbom.NewStorage(db, blobStore, cachePrefix)
		apiServer.SetSBOMStorage(sbomStore)
		apiServer.SetSBOMGenerator(sbom.NewGenerator(db, Version))
		adapter.SetSBOMWriter(sbomAdapterWriter{st: sbomStore})
		adapter.SetLicenseMetadataWriter(sbomStore)
		log.Info().Str("format", "cyclonedx-json").Msg("SBOM storage enabled")
	}

	// Resolve global token once (shared by proxy Basic-auth + admin PAT-Bearer paths).
	globalToken := ""
	if cfg.ProxyAuth.Enabled && cfg.ProxyAuth.GlobalTokenEnv != "" {
		globalToken = os.Getenv(cfg.ProxyAuth.GlobalTokenEnv)
	}

	// Shared audit writer for the new vuln-scan event types (super_token_used etc).
	// Inherits the alerter constructed earlier so vuln-scan events fan out to
	// webhook/Slack/email per channel filter configuration.
	adminAudit := auth.NewAuditWriter(db).WithAlerter(alerterInstance)

	// Init proxy auth middleware (if enabled).
	var apiKeyMw *auth.APIKeyMiddleware
	if cfg.ProxyAuth.Enabled {
		apiKeyMw = auth.NewAPIKeyMiddleware(db, globalToken).
			WithProjectService(projectSvc).
			WithAuditWriter(adminAudit)
		log.Info().Msg("proxy API key authentication enabled")
	}
	// SetProxyAuth on apiServer so it can conditionally register API key management endpoints.
	apiServer.SetProxyAuth(cfg.ProxyAuth.Enabled, cfg.Auth.Enabled)

	// Wire admin-API auth chain: Authorization Bearer <PAT> first, OIDC cookie fallback.
	// Always-on so CI tokens authenticate even when OIDC is disabled.
	//
	// The chain fails CLOSED by default. It is opened (AllowUnauthenticated) ONLY in
	// the genuine no-auth dev mode where neither OIDC auth nor proxy_auth is enabled.
	// In proxy-auth-only mode (proxy_auth on, OIDC off) an anonymous request must be
	// rejected — admins authenticate with the global token as `Authorization: Bearer`
	// (it carries scope "*"). This closes the "open admin API" footgun where enabling
	// proxy_auth alone left release/quarantine/policy-mode reachable without credentials.
	noAuthDevMode := !cfg.Auth.Enabled && !cfg.ProxyAuth.Enabled
	adminPATMw := auth.NewPATBearerMiddleware(db, globalToken, adminAudit)
	adminChain := auth.NewAdminAuthChain(adminPATMw, oidcMw).AllowUnauthenticated(noAuthDevMode)
	apiServer.SetAdminAuthChain(adminChain, adminPATMw)
	// Enforce admin-API scopes whenever ANY auth mechanism is active (OIDC auth or
	// proxy_auth). Only the fully open no-auth dev mode skips the scope gate. In
	// proxy-auth-only mode the global token ("*") still satisfies every scope, while
	// an anonymous request is now 403'd at the scope gate (defense-in-depth behind the
	// fail-closed chain above).
	apiServer.SetAdminScopeEnforcement(!noAuthDevMode)

	host := cfg.Server.Host
	if host == "" {
		host = "0.0.0.0"
	}

	// wrapProxy applies the API key middleware to a handler if proxy auth is enabled.
	// Authenticate populates the request scopes; RequireScope("proxy:fetch") then
	// rejects any token that lacks the proxy:fetch capability (the global "*" token
	// always passes). Order matters: authenticate first, then authorize.
	wrapProxy := func(h http.Handler) http.Handler {
		if apiKeyMw != nil {
			return apiKeyMw.Authenticate(auth.RequireScope("proxy:fetch")(h))
		}
		return h
	}

	// Rate limiter — always constructed so endpoints outside the vuln-scan
	// gate (project SBOM export) stay protected. Vuln-scan adds its own
	// dimensions on top inside setupVulnScan.
	defaultRate := rateOrDefault(cfg.VulnScan.RateLimit.UploadsPerHour, 60)
	apiRateLimiter := auth.NewRateLimiter(defaultRate, 10).
		WithDimensionLimit("sbom-download", 30.0/60.0, 5).
		// Manual feed refresh is an outbound fetch to a third-party host: 6/hour
		// with a burst of 2 covers an operator retrying after fixing the feed,
		// and stops an admin script from pointing the gate at the provider.
		WithDimensionLimit("feed-refresh", 6.0/3600.0, 2)
	apiServer.SetRateLimiter(apiRateLimiter)

	// Vulnerability-scan wiring MUST run before apiServer.Routes() — Routes()
	// snapshots the route table at call time, and the vuln-scan + AI route
	// groups are only registered when VulnEnabled()/AIEnabled() report true,
	// which requires SetVulnDeps + SetAIDeps to have run.
	if cfg.VulnScan.Enabled {
		setupVulnScan(ctx, cfg, db, blobStore, projectSvc, apiServer, alerterInstance, guardDog)
	}

	// Build HTTP servers
	servers := []struct {
		name    string
		port    int
		handler http.Handler
	}{
		{"pypi", cfg.Ports.PyPI, wrapProxy(pypiAdapter)},
		{"npm", cfg.Ports.NPM, wrapProxy(npmAdapter)},
		{"nuget", cfg.Ports.NuGet, wrapProxy(nugetAdapter)},
		{"docker", cfg.Ports.Docker, wrapProxy(dockerAdapter)},
		{"maven", cfg.Ports.Maven, wrapProxy(mavenAdapter)},
		{"rubygems", cfg.Ports.RubyGems, wrapProxy(rubygemsAdapter)},
		{"gomod", cfg.Ports.GoMod, wrapProxy(gomodAdapter)},
		{"admin", cfg.Ports.Admin, apiServer.Routes()},
	}

	log.Info().Msg("shieldoo-gate starting")

	// Start Docker sync service (if enabled). Uses ctx for graceful shutdown.
	if cfg.Upstreams.Docker.Sync.Enabled {
		resolver := docker.NewRegistryResolver(cfg.Upstreams.Docker)
		syncSvc := docker.NewSyncService(db, cacheStore, scanEngine, policyEngine, resolver, cfg.Upstreams.Docker.Sync)
		apiServer.SetSyncService(syncSvc)
		go syncSvc.Start(ctx)
		log.Info().Msg("docker sync service enabled")
	}

	// Start rescan scheduler (if enabled).
	if cfg.Rescan.Enabled {
		rescanScheduler := scheduler.NewRescanScheduler(db, cacheStore, scanEngine, policyEngine, cfg.Rescan)
		rescanScheduler.Start()
		defer rescanScheduler.Stop()
		apiServer.SetRescanNotifier(rescanScheduler.Notify)
		log.Info().Msg("rescan scheduler enabled")
	}

	// Start version-diff retention scheduler (90-day CLEAN row cleanup) only when
	// the version-diff scanner is enabled. SUSPICIOUS+ rows are kept indefinitely.
	if cfg.Scanners.VersionDiff.Enabled {
		vdiffRetention := scheduler.NewVersionDiffRetentionScheduler(db)
		vdiffRetention.Start()
		defer vdiffRetention.Stop()
	}

	// Always-on scan_results retention (90-day cleanup; rows referenced by
	// artifact_status.last_scan_id are retained). audit_log stays append-only
	// per security invariant — producer-side dedup gates its growth.
	scanResultsRetention := scheduler.NewScanResultsRetentionScheduler(db)
	scanResultsRetention.Start()
	defer scanResultsRetention.Stop()

	// Start scratch temp janitor when Trivy is enabled (Trivy is the main /tmp
	// scratch producer). Backstops the hard-kill leak the per-scan defer cannot
	// cover — see docs/scanners.md "Scratch cleanup" and the plan. maxAge floors
	// at 1h and scales to 5× the scan timeout so an in-flight scan's scratch is
	// always too fresh to delete. Denylist guards the gRPC socket and the legacy
	// /tmp push blob store (shieldoo-gate-blobs, pending -migrate-push-blobs).
	if cfg.Scanners.Trivy.Enabled {
		janitorMaxAge := time.Hour
		if five := 5 * scanTimeout; five > janitorMaxAge {
			janitorMaxAge = five
		}
		bridgeSocket := cfg.Scanners.GuardDog.BridgeSocket
		if bridgeSocket == "" {
			bridgeSocket = "/tmp/shieldoo-bridge.sock"
		}
		janitor := tmpjanitor.New(tmpjanitor.Config{
			Dir:      os.TempDir(),
			MaxAge:   janitorMaxAge,
			Denylist: []string{"shieldoo-gate-blobs", filepath.Base(bridgeSocket)},
		})
		go janitor.Run(ctx)
		log.Info().Dur("max_age", janitorMaxAge).Msg("scratch temp janitor enabled")
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Start 5 HTTP servers using errgroup
	g, gctx := errgroup.WithContext(ctx)

	httpServers := make([]*http.Server, len(servers))
	for i, s := range servers {
		i, s := i, s
		addr := fmt.Sprintf("%s:%d", host, s.port)
		srv := &http.Server{
			Addr:              addr,
			Handler:           s.handler,
			ReadHeaderTimeout: 30 * time.Second,
		}
		httpServers[i] = srv

		g.Go(func() error {
			log.Info().Str("service", s.name).Str("addr", addr).Msg("listening")
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("%s listener: %w", s.name, err)
			}
			return nil
		})
	}

	// Wait for shutdown signal
	go func() {
		select {
		case sig := <-sigCh:
			log.Info().Str("signal", sig.String()).Msg("shutdown signal received")
		case <-gctx.Done():
		}

		cancel()

		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer shutdownCancel()

		for _, srv := range httpServers {
			if err := srv.Shutdown(shutdownCtx); err != nil {
				log.Warn().Err(err).Str("addr", srv.Addr).Msg("error during server shutdown")
			}
		}
	}()

	if err := g.Wait(); err != nil {
		log.Error().Err(err).Msg("server error")
	}

	// Flush pending last_used_at updates before exit.
	if apiKeyMw != nil {
		apiKeyMw.Stop()
	}
	// Stop the rate-limiter janitor goroutine.
	apiRateLimiter.Stop()
	// Stop the session-store janitor goroutine.
	sessionStore.Stop()

	log.Info().Msg("shieldoo-gate stopped")
}

// parseDuration parses a duration string, returning the fallback on error.
func parseDuration(s string, fallbackDur time.Duration) time.Duration {
	if s == "" {
		return fallbackDur
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return fallbackDur
	}
	return d
}

// scanErrorModeFromConfig maps the raw policy.on_scan_error string to the
// policy enum, defaulting to quarantine.
func scanErrorModeFromConfig(raw string) policy.ScanErrorMode {
	switch raw {
	case "block":
		return policy.ScanErrorModeBlock
	case "fail_open":
		return policy.ScanErrorModeFailOpen
	default:
		return policy.ScanErrorModeQuarantine
	}
}

// scannerCriticalityFromConfig maps the raw scanners.criticality map to typed
// scanner criticalities. Any value other than "required" is best-effort.
func scannerCriticalityFromConfig(raw map[string]string) map[string]scanner.Criticality {
	out := make(map[string]scanner.Criticality, len(raw))
	for name, value := range raw {
		if value == "required" {
			out[name] = scanner.CriticalityRequired
		} else {
			out[name] = scanner.CriticalityBestEffort
		}
	}
	return out
}

// validateScannerCriticality fails startup when a configured *required* scanner
// is not registered (unless on_scan_error=fail_open, which downgrades it to a
// warning so operators can run degraded). A missing *best-effort* scanner is
// only a warning, never fatal: an unlisted scanner already defaults to
// best-effort, so a best_effort entry for an absent scanner is a harmless no-op.
// This keeps the shipped example config — which lists optional, disabled
// scanners as best_effort — bootable, and lets a single config reference
// scanners that are not currently enabled.
func validateScannerCriticality(scanners []scanner.Scanner, criticality map[string]scanner.Criticality, mode policy.ScanErrorMode) error {
	registered := make(map[string]struct{}, len(scanners))
	for _, sc := range scanners {
		registered[sc.Name()] = struct{}{}
	}
	for name, value := range criticality {
		if _, ok := registered[name]; ok {
			continue
		}
		if value != scanner.CriticalityRequired {
			log.Warn().Str("scanner", name).Msg("best-effort scanner has configured criticality but is not registered (ignored)")
			continue
		}
		if mode == policy.ScanErrorModeFailOpen {
			log.Warn().Str("scanner", name).Msg("required scanner is not registered, allowed because policy.on_scan_error=fail_open")
			continue
		}
		return fmt.Errorf("required scanner %q is configured but not registered", name)
	}

	// Warn when fail-closed is configured but inert: on_scan_error is
	// quarantine/block (the operator wants required-scanner failures to fail
	// closed) yet no registered scanner is marked `required`, so every scanner
	// outage silently serves the artifact unscanned. fail_open is the explicit
	// serve-on-error escape hatch and is therefore exempt.
	if mode != policy.ScanErrorModeFailOpen && !hasRegisteredRequiredScanner(registered, criticality) {
		log.Warn().Str("on_scan_error", string(mode)).
			Msg("policy.on_scan_error is set but no registered scanner is marked 'required'; scanner outages will serve artifacts unscanned. Mark a scanner 'required' in scanners.criticality to fail closed.")
	}
	return nil
}

// hasRegisteredRequiredScanner reports whether at least one scanner is both
// configured as required and actually registered. Used to detect an inert
// fail-closed configuration.
func hasRegisteredRequiredScanner(registered map[string]struct{}, criticality map[string]scanner.Criticality) bool {
	for name, value := range criticality {
		if value != scanner.CriticalityRequired {
			continue
		}
		if _, ok := registered[name]; ok {
			return true
		}
	}
	return false
}

// pathUnderTemp reports whether p is os.TempDir() or a descendant of it. Uses
// component-wise containment (filepath.Rel) so a sibling like /tmpdata is NOT
// wrongly flagged the way a naive string-prefix check would.
func pathUnderTemp(p string) bool {
	rel, err := filepath.Rel(filepath.Clean(os.TempDir()), filepath.Clean(p))
	if err != nil {
		return false
	}
	return rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
}

// fallback returns val if non-empty, otherwise defaultVal.
func fallback(val, defaultVal string) string {
	if val != "" {
		return val
	}
	return defaultVal
}

// orDefault is an alias for fallback; used in the license-policy wiring for
// slightly better readability when the defaults are policy-semantic values
// like "allow" or "any_allowed".
func orDefault(val, defaultVal string) string { return fallback(val, defaultVal) }

// sbomAdapterWriter bridges adapter.SBOMAsyncWriter to sbom.Storage.Write.
// Kept here (not inside the sbom package) so the sbom package does not need to
// import adapter and avoid a dependency cycle.
type sbomAdapterWriter struct {
	st sbom.Storage
}

func (s sbomAdapterWriter) Write(ctx context.Context, artifactID, format string, raw []byte, scannerLicenses []string) error {
	_, err := s.st.Write(ctx, artifactID, format, raw, scannerLicenses)
	return err
}
