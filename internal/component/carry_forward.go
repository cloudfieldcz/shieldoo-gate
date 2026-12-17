package component

import (
	"context"
	"database/sql"
	"errors"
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
// So for every finding of the previous done run that a degraded scanner contributed to:
//   - missing from this run, and its package@version is still in this run's SBOM (or
//     the SBOM is byte-identical): it is copied into this run, unsuppressed, so the
//     active ignores are re-applied to it like any other finding;
//   - present with a lower severity (an INFO placeholder): the previous severity, CVSS
//     and summary are kept, as the max rule would have done with the scanner up;
//   - present either way: detected_by keeps the degraded scanner, so a second outage in
//     a row still carries it.
//
// Must run before applyExistingIgnores and before the findings are persisted.
func (s *scanServiceImpl) carryForwardDegraded(ctx context.Context, run *ScanRun, result *ScanResult, body []byte) {
	degraded, all := degradedScanners(result.ScannerStatus)
	if !all && len(degraded) == 0 {
		return
	}
	prev, err := s.store.FindPreviousSuccessfulRun(ctx, run.ComponentID, run.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return
	}
	if err != nil {
		log.Warn().Err(err).Int64("run_id", run.ID).Msg("scan_service: carry-forward previous run lookup")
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
		for _, id := range by {
			if all || degraded[id] {
				lost = append(lost, id)
			}
		}
		if len(lost) == 0 {
			continue
		}
		if cur, ok := current[keyOf(pf)]; ok {
			if severityRank(pf.Severity) > severityRank(cur.Severity) {
				cur.Severity = pf.Severity
				if pf.Summary != "" {
					cur.Summary = pf.Summary
				}
				raised++
			}
			if pf.CVSSScore > cur.CVSSScore {
				cur.CVSSScore = pf.CVSSScore
			}
			if cur.FixedVersion == "" {
				cur.FixedVersion = pf.FixedVersion
			}
			cur.DetectedBy = manifest.DetectedByJSON(unionSorted(ParseDetectedBy(cur.DetectedBy), lost))
			continue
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
