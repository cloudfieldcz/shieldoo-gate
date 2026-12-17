package policy

import (
	"fmt"
	"strings"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Action describes what the policy engine should do with a request.
type Action string

const (
	ActionAllow            Action = "allow"
	ActionBlock            Action = "block"
	ActionQuarantine       Action = "quarantine"
	ActionAllowWithWarning Action = "allow_with_warning"
	ActionRetryLater       Action = "retry_later"
)

// ScanErrorMode controls how the policy engine reacts when a required scanner
// fails to produce a verdict.
type ScanErrorMode string

const (
	ScanErrorModeQuarantine ScanErrorMode = "quarantine"
	ScanErrorModeBlock      ScanErrorMode = "block"
	ScanErrorModeFailOpen   ScanErrorMode = "fail_open"
)

// ScanUnavailable records one required scanner that failed, along with the
// applied policy mode. Carried on PolicyResult so adapters can audit the event
// regardless of the final action.
type ScanUnavailable struct {
	Scanner string
	Kind    string
	Mode    string
}

// PolicyResult is the outcome of evaluating a policy against an artifact.
type PolicyResult struct {
	Action          Action
	Reason          string
	Warnings        []string // non-blocking notes surfaced to audit + response headers
	ScanUnavailable []ScanUnavailable

	// Set only when a project override decided Action (ADR-023).
	OverrideID   int64
	OverrideKind string // OverrideKindAllow | OverrideKindDeny
	// BaseAction and BaseReason hold the shared verdict: no override, no
	// project, global license policy, reason marked soft or hard. EvaluateReport
	// always sets them; the shared artifact_status is written from them.
	BaseAction Action
	BaseReason string

	// LookupFailed is set when Action is a fail-closed block because the
	// license policy or license metadata could not be read — a transient
	// error, not a decision about the artifact. Callers that persist a
	// verdict (license re-evaluation) skip such results.
	LookupFailed bool

	// LicenseMetadataMissing is set by EvaluateLicensesOnly when the license
	// policy applied but no sbom_metadata row is stored (or no SBOM store is
	// configured), so Action came from the missing-metadata rule, not from
	// evaluated licenses. A row with an empty license list does not set it.
	LicenseMetadataMissing bool
}

// SharedAction returns the project-independent action: BaseAction when set,
// otherwise Action (a result not built by EvaluateReport).
func (r PolicyResult) SharedAction() (Action, string) {
	if r.BaseAction != "" {
		return r.BaseAction, r.BaseReason
	}
	return r.Action, r.Reason
}

// AllowlistEntry represents a parsed allowlist specification.
// Currently supports exact version matching via "eco:name:==version".
type AllowlistEntry struct {
	Ecosystem string
	Name      string
	Version   string // exact version, empty means all versions
}

// ParseAllowlistEntry parses an entry of the form "eco:name:==version".
// The version specifier "==" prefix is stripped; if omitted, all versions match.
//
// The package name is run through scanner.CanonicalPackageName so admins can
// write either form for ecosystems with multiple wire spellings (notably PyPI:
// `pypi:strawberry-graphql:==0.263.0` and `pypi:strawberry_graphql:==0.263.0`
// produce the same entry and both match the canonical artifact name).
func ParseAllowlistEntry(entry string) (AllowlistEntry, error) {
	parts := strings.SplitN(entry, ":", 3)
	if len(parts) < 2 {
		return AllowlistEntry{}, fmt.Errorf("policy: invalid allowlist entry %q: expected eco:name or eco:name:==version", entry)
	}

	if err := scanner.ValidatePackageName(scanner.Ecosystem(parts[0]), parts[1]); err != nil {
		return AllowlistEntry{}, fmt.Errorf("policy: invalid allowlist entry %q: %w", entry, err)
	}
	e := AllowlistEntry{
		Ecosystem: parts[0],
		Name:      scanner.CanonicalPackageName(scanner.Ecosystem(parts[0]), parts[1]),
	}

	if len(parts) == 3 {
		versionSpec := parts[2]
		if strings.HasPrefix(versionSpec, "==") {
			e.Version = strings.TrimPrefix(versionSpec, "==")
		} else {
			// Accept bare version as exact match for convenience.
			e.Version = versionSpec
		}
		// NuGet versions are case-insensitive (#406).
		e.Version = scanner.CanonicalVersion(scanner.Ecosystem(e.Ecosystem), e.Version)
	}

	return e, nil
}

// isAllowlisted returns true if the artifact matches any entry in the allowlist.
// Names are compared in canonical form (scanner.CanonicalPackageName, keyed on
// the base ecosystem) on both sides, so NuGet matches case-insensitively and
// PyPI matches either PEP 503 / PEP 427 spelling; other ecosystems stay exact.
func isAllowlisted(artifact scanner.Artifact, allowlist []AllowlistEntry) bool {
	artifactName := scanner.CanonicalPackageName(artifact.Ecosystem, artifact.Name)
	for _, entry := range allowlist {
		if entry.Ecosystem != string(artifact.Ecosystem) {
			continue
		}
		if scanner.CanonicalPackageName(scanner.Ecosystem(entry.Ecosystem), entry.Name) != artifactName {
			continue
		}
		// Empty version means all versions are allowed.
		if entry.Version == "" || scanner.CanonicalVersion(scanner.Ecosystem(entry.Ecosystem), entry.Version) == scanner.CanonicalVersion(artifact.Ecosystem, artifact.Version) {
			return true
		}
	}
	return false
}
