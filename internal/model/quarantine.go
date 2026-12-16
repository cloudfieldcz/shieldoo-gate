package model

import "strings"

// Quarantine reason prefixes that mark a hard quarantine (ADR-023). A hard
// quarantine blocks every project. A project ALLOW override never lifts it.
// Every other QUARANTINED status is a policy verdict that a project ALLOW
// override may accept for its own project.
const (
	HardQuarantinePrefixIntegrity     = "INTEGRITY VIOLATION"
	HardQuarantinePrefixTagMutability = "tag mutability detected"
	HardQuarantinePrefixSandbox       = "sandbox behavioral analysis"
	HardQuarantinePrefixManual        = "manual quarantine"
)

var hardQuarantinePrefixes = []string{
	HardQuarantinePrefixIntegrity,
	HardQuarantinePrefixTagMutability,
	HardQuarantinePrefixSandbox,
	HardQuarantinePrefixManual,
}

// IsHardQuarantine reports whether a quarantine reason marks a hard
// quarantine. An empty reason counts as hard: the source is unknown, so the
// gate fails closed.
func IsHardQuarantine(reason string) bool {
	if strings.TrimSpace(reason) == "" {
		return true
	}
	for _, p := range hardQuarantinePrefixes {
		if strings.HasPrefix(reason, p) {
			return true
		}
	}
	return false
}
