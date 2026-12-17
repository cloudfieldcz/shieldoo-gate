package scanner

import (
	"context"
	"time"
)

type Ecosystem string

const (
	EcosystemPyPI   Ecosystem = "pypi"
	EcosystemNPM    Ecosystem = "npm"
	EcosystemDocker Ecosystem = "docker"
	EcosystemNuGet  Ecosystem = "nuget"
	EcosystemMaven    Ecosystem = "maven"
	EcosystemRubyGems Ecosystem = "rubygems"
	EcosystemGo       Ecosystem = "go"
)

type Verdict string

const (
	VerdictClean      Verdict = "CLEAN"
	VerdictSuspicious Verdict = "SUSPICIOUS"
	VerdictMalicious  Verdict = "MALICIOUS"
)

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type Artifact struct {
	ID          string
	Ecosystem   Ecosystem
	Name        string
	Version     string
	LocalPath   string
	Filename    string // original filename (e.g. "requests-2.32.3-py3-none-any.whl")
	SHA256      string
	SizeBytes   int64
	UpstreamURL string
	// ExtraLicenses holds additional license strings discovered outside the
	// normal scan path (e.g. Maven effective-POM parent chain resolution).
	// Populated by the adapter before ScanAll; merged into ScanResult.Licenses
	// by the Trivy scanner alongside its own extraction results.
	ExtraLicenses []string
	// SourceEcosystem is the ecosystem stored on the artifact row, set by
	// Engine.ScanAll when it hands a scanner an artifact from an extra
	// upstream index (`npm__private`): Ecosystem then holds the base
	// ecosystem (`npm`), which every scanner matches and sends to external
	// services, while the ID, cache key and artifact_status stay namespaced.
	// Empty for an artifact of the default index. Read it through
	// StoredEcosystem.
	SourceEcosystem Ecosystem
}

// StoredEcosystem returns the ecosystem the artifact row carries: the
// namespaced form (`npm__private`) for an extra-index artifact, else
// Ecosystem. Scanners that query earlier artifacts (version-diff) must key on
// it, so a baseline never crosses upstream indexes.
func (a Artifact) StoredEcosystem() Ecosystem {
	if a.SourceEcosystem != "" {
		return a.SourceEcosystem
	}
	return a.Ecosystem
}

type Finding struct {
	Severity    Severity
	Category    string
	Description string
	Location    string
	IoCs        []string
}

type ScanResult struct {
	Verdict        Verdict
	Confidence     float32
	Findings       []Finding
	ScannerID      string
	ScannerVersion string
	Duration       time.Duration
	ScannedAt      time.Time
	Error          error

	// SBOMContent is the serialized SBOM produced by the scanner (e.g. Trivy
	// in CycloneDX mode). Empty for scanners that do not produce SBOMs.
	SBOMContent []byte
	// SBOMFormat is the format string (e.g. "cyclonedx-json").
	SBOMFormat string
	// Licenses is a pre-extracted, deduplicated list of SPDX IDs from the SBOM.
	// Used by the license evaluator so the blob does not need to be re-parsed.
	Licenses []string
}

type Scanner interface {
	Name() string
	Version() string
	SupportedEcosystems() []Ecosystem
	Scan(ctx context.Context, artifact Artifact) (ScanResult, error)
	HealthCheck(ctx context.Context) error
}

// Criticality declares whether a scanner must produce a verdict before an
// artifact can become servable. Required scanners fail closed on error;
// best-effort scanners fail open (logged and counted, never blocking alone).
type Criticality string

const (
	CriticalityRequired   Criticality = "required"
	CriticalityBestEffort Criticality = "best_effort"
)

// ScanRetryConfig controls bounded retry of retryable scanner errors.
type ScanRetryConfig struct {
	MaxAttempts int
	Backoff     time.Duration
}

// ScanReport captures scan completeness for one artifact: which scanners were
// expected to run, their successful results, which ones errored (with the
// classified error), and which were skipped (best-effort excludes).
type ScanReport struct {
	Expected []string
	Results  []ScanResult
	Errored  map[string]*ScanError
	Skipped  []string
}

func (r ScanReport) SuccessfulResults() []ScanResult {
	return r.Results
}
