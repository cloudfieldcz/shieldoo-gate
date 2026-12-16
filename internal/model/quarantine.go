package model

import (
	"fmt"
	"strings"
)

// Quarantine classes (ADR-023). A soft quarantine carries SoftQuarantinePrefix
// in its reason; a project ALLOW override may accept it for its own project.
// Every other reason, including an empty or unknown one, is a hard
// quarantine: it blocks every project, cannot be released, and a later scan
// must not overwrite it.
const (
	SoftQuarantinePrefix = "soft quarantine: "
	// SoftLicenseQuarantinePrefix marks a soft quarantine from the global
	// license policy. The serve gate re-evaluates it against the requesting
	// project's own license policy.
	SoftLicenseQuarantinePrefix = SoftQuarantinePrefix + "license policy:"

	// ScanUnavailableReason is written with status PENDING_SCAN when a
	// required scanner did not produce a verdict. It is not a quarantine.
	ScanUnavailableReason = "scan pending: required scanner unavailable"

	// Descriptive prefixes for hard quarantine writers.
	HardQuarantinePrefixIntegrity     = "INTEGRITY VIOLATION"
	HardQuarantinePrefixTagMutability = "tag mutability detected"
	HardQuarantinePrefixSandbox       = "sandbox behavioral analysis"
	HardQuarantinePrefixManual        = "manual quarantine"
	HardQuarantinePrefixThreatFeed    = "threat feed:"
)

// SQLSoftQuarantineLike is a LIKE pattern that matches soft quarantine reasons.
const SQLSoftQuarantineLike = SoftQuarantinePrefix + "%"

// SQLIsSoftQuarantine returns an SQL predicate that is true when column
// starts with SoftQuarantinePrefix. Unlike LIKE, which ignores ASCII case in
// SQLite, the comparison is exact in both SQLite and PostgreSQL, so it
// agrees with IsHardQuarantine. column must be a trusted identifier.
func SQLIsSoftQuarantine(column string) string {
	return fmt.Sprintf("SUBSTR(%s, 1, %d) = '%s'", column, len(SoftQuarantinePrefix), SoftQuarantinePrefix)
}

// IsHardQuarantine reports whether a quarantine reason marks a hard
// quarantine. Only a reason with SoftQuarantinePrefix is soft.
func IsHardQuarantine(reason string) bool {
	return !strings.HasPrefix(reason, SoftQuarantinePrefix)
}

// IsLicenseQuarantine reports whether a reason marks a soft license quarantine.
func IsLicenseQuarantine(reason string) bool {
	return strings.HasPrefix(reason, SoftLicenseQuarantinePrefix)
}

// SoftReason marks reason as a soft quarantine reason.
func SoftReason(reason string) string {
	if strings.HasPrefix(reason, SoftQuarantinePrefix) {
		return reason
	}
	return SoftQuarantinePrefix + reason
}

// SoftLicenseReason marks reason as a soft license quarantine reason.
func SoftLicenseReason(reason string) string {
	if IsLicenseQuarantine(reason) {
		return reason
	}
	return SoftLicenseQuarantinePrefix + " " + reason
}
