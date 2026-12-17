package component

import (
	"context"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
)

// degradedScanners reads a run's scanner_status map and returns the scanners whose
// outcome was not "ok". all is true when the whole engine failed (ScanService.Run
// records that as "engine": "error: …"), in which case every previous finding counts.
// "engine": "noop" (no scanner configured) is not an outage.
func degradedScanners(status map[string]string) (ids map[string]bool, all bool) {
	ids = map[string]bool{}
	for k, v := range status {
		if k == "engine" {
			if strings.HasPrefix(v, "error") {
				all = true
			}
			continue
		}
		if v != "ok" {
			ids[k] = true
		}
	}
	return ids, all
}

// severityRank orders the severities a finding can carry; unknown values rank lowest.
func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	}
	return 0
}

// sbomPackageSet returns the lowercase name + raw version pairs an SBOM declares,
// under every spelling a scanner may report a finding with: the CycloneDX name, the
// OSV query name (source package for OS distros) and the purl-derived name.
func sbomPackageSet(body []byte) (map[[2]string]struct{}, error) {
	comps, err := manifest.ParseCycloneDXComponents(body)
	if err != nil {
		return nil, err
	}
	set := make(map[[2]string]struct{}, len(comps)*2)
	add := func(name, version string) {
		if name != "" && version != "" {
			set[[2]string{strings.ToLower(name), version}] = struct{}{}
		}
	}
	for _, c := range comps {
		add(c.Name, c.Version)
		add(c.OSVName, c.OSVVersion)
		if ref, ok := PackageRefFromPURL(c.Purl); ok {
			add(ref.Name, c.Version)
		}
	}
	return set, nil
}

// carryForwardDegraded keeps a scanner outage from looking like a fix.
//
// When a manifest scanner errors or times out it returns no findings, or only some
// (OSV keeps the chunks that finished; a cut-off hydration reports INFO placeholders).
// Published as is, the run would drop those findings from the component's current
// state — counts, Active tab, resolved CVEs — and the next healthy run, diffed against
// it, would report every one of them as new again (scan.new_critical, shdg --fail-on).
//
// So for every finding of prev (the previous done run) that a degraded scanner
// contributed to:
//   - missing from this run, the degraded scanner's finding set is partial (not in
//     result.CompleteFindings), and its package@version is still in this run's SBOM
//     (or the SBOM is byte-identical): it is copied into this run, unsuppressed, so
//     the active ignores are re-applied to it like any other finding. A scanner that
//     covered every package and only lacks details (OSV records it could not fetch)
//     vouches for its finding set: a finding it no longer reports is resolved;
//   - present with a lower severity, and the degraded scanner is partial: the previous
//     severity, CVSS and summary are kept, as the max rule would have done with the
//     scanner up. This also applies when the lower severity comes from a healthy
//     scanner: detection wins over a possibly stale score until the degraded scanner
//     answers again. A complete scanner did score the finding, so only its
//     unknown-severity placeholder is replaced, never a real lower score;
//   - present either way: detected_by keeps the degraded scanner, so a second outage in
//     a row still carries it.
//
// Must run before applyExistingIgnores and before the findings are persisted.
func (s *scanServiceImpl) carryForwardDegraded(ctx context.Context, run, prev *ScanRun, result *ScanResult, body []byte) {
	degraded, all := degradedScanners(result.ScannerStatus)
	if !all && len(degraded) == 0 {
		return
	}
	prevFindings, err := s.store.FindingsByRun(ctx, prev.ID)
	if err != nil {
		log.Warn().Err(err).Int64("run_id", run.ID).Msg("scan_service: carry-forward previous findings")
		return
	}

	sameSBOM := prev.SBOMSHA256 != "" && prev.SBOMSHA256 == run.SBOMSHA256
	var present map[[2]string]struct{}
	if !sameSBOM {
		present, err = sbomPackageSet(body)
		if err != nil {
			log.Warn().Err(err).Int64("run_id", run.ID).Msg("scan_service: carry-forward SBOM parse")
			return
		}
	}

	current := make(map[findingKey]*ScanFinding, len(result.Findings))
	for _, f := range result.Findings {
		current[keyOf(f)] = f
	}

	var carried, raised, notInSBOM int
	for _, pf := range prevFindings {
		by := ParseDetectedBy(pf.DetectedBy)
		var lost []string
		partial := false
		for _, id := range by {
			if all || degraded[id] {
				lost = append(lost, id)
				if all || !result.CompleteFindings[id] {
					partial = true
				}
			}
		}
		if len(lost) == 0 {
			continue
		}
		if cur, ok := current[keyOf(pf)]; ok {
			// A partial scanner may not have scored this finding at all, so the
			// previous severity stays. A complete one did score it: only its
			// unknown-severity placeholder is replaced, never a real lower score
			// (else one unfetchable record would pin an old CRITICAL forever).
			if partial || isUnknownSeverity(cur) {
				if severityRank(pf.Severity) > severityRank(cur.Severity) {
					cur.Severity = pf.Severity
					// Always the previous summary, even empty: a placeholder
					// ("severity unknown: …") must never sit next to a known severity.
					cur.Summary = pf.Summary
					raised++
				}
				if pf.CVSSScore > cur.CVSSScore {
					cur.CVSSScore = pf.CVSSScore
				}
			}
			if cur.FixedVersion == "" {
				cur.FixedVersion = pf.FixedVersion
			}
			cur.DetectedBy = manifest.DetectedByJSON(unionSorted(ParseDetectedBy(cur.DetectedBy), lost))
			continue
		}
		if !partial {
			continue // the degraded scanner covered every package: really resolved
		}
		if !sameSBOM {
			if _, ok := present[[2]string{strings.ToLower(pf.PackageName), pf.PackageVersion}]; !ok {
				notInSBOM++
				continue
			}
		}
		cp := &ScanFinding{
			CVEID:          pf.CVEID,
			PackageName:    pf.PackageName,
			PackageVersion: pf.PackageVersion,
			Ecosystem:      pf.Ecosystem,
			Severity:       pf.Severity,
			CVSSScore:      pf.CVSSScore,
			FixedVersion:   pf.FixedVersion,
			Summary:        pf.Summary,
			DetectedBy:     pf.DetectedBy,
		}
		result.Findings = append(result.Findings, cp)
		current[keyOf(cp)] = cp
		carried++
	}
	if carried+raised+notInSBOM == 0 {
		return
	}
	names := make([]string, 0, len(degraded))
	for id := range degraded {
		names = append(names, id)
	}
	sort.Strings(names)
	log.Warn().
		Int64("run_id", run.ID).
		Int64("component_id", run.ComponentID).
		Int64("previous_run_id", prev.ID).
		Strs("degraded_scanners", names).
		Bool("engine_error", all).
		Int("carried_forward", carried).
		Int("severity_kept", raised).
		Int("not_in_sbom", notInSBOM).
		Msg("scan_service: scanner degraded, previous findings carried forward instead of resolved")
}

// unknownSeverityPrefix starts the summary a manifest scanner gives a finding whose
// severity it could not determine (manifest.Finding.SeverityUnknown, reported at INFO).
const unknownSeverityPrefix = "severity unknown:"

// isUnknownSeverity reports whether f is such a placeholder.
func isUnknownSeverity(f *ScanFinding) bool {
	return severityRank(f.Severity) == 0 && strings.HasPrefix(f.Summary, unknownSeverityPrefix)
}

func unionSorted(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string{}, a...), b...) {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
