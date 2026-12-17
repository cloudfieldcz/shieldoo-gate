package osv

import "strings"

// OSV publishes OS advisories under distribution-specific IDs: one record per
// CVE (ALPINE-CVE-2024-0727, DEBIAN-CVE-…, UBUNTU-CVE-…) that names the CVE
// only in upstream[], plus roll-up advisories (Debian DSA/DLA, Ubuntu USN)
// that list every CVE an update fixed. Trivy and the CVE-ignore tables key on
// the CVE ID, so findings are reported under the CVE: per-CVE records are
// mapped to their CVE, and roll-ups are dropped when the per-CVE records of
// the same query already cover all their CVEs.
//
// Other IDs are kept as they are: language advisories (GHSA, PYSEC, …) and
// AlmaLinux/Rocky ALSA/RLSA errata, which have no per-CVE records (an erratum
// is one advisory for several CVEs, with one severity).

// distroCVEPrefixes are the per-CVE record prefixes ("<PREFIX>CVE-YYYY-N").
var distroCVEPrefixes = []string{"ALPINE-", "DEBIAN-", "UBUNTU-"}

// rollupPrefixes are the multi-CVE roll-up advisory prefixes.
var rollupPrefixes = []string{"DSA-", "DLA-", "DTSA-", "USN-"}

// normalizedVuln is one finding to emit: osvID is the OSV record (details,
// URL), findingID the ID stored on the finding.
type normalizedVuln struct {
	osvID     string
	findingID string
}

func hasAnyPrefix(id string, prefixes []string) (string, bool) {
	for _, p := range prefixes {
		if strings.HasPrefix(id, p) {
			return p, true
		}
	}
	return "", false
}

// upstreamCVEs returns the CVE-* entries of a record's upstream[] list.
func upstreamCVEs(d vulnDetail) []string {
	var out []string
	for _, u := range d.Upstream {
		if strings.HasPrefix(u, "CVE-") {
			out = append(out, u)
		}
	}
	return out
}

// distroRecordCVE returns the CVE a per-CVE distro record stands for, or ""
// when id is not such a record.
func distroRecordCVE(id string, d vulnDetail) string {
	p, ok := hasAnyPrefix(id, distroCVEPrefixes)
	if !ok || !strings.HasPrefix(id[len(p):], "CVE-") {
		return ""
	}
	if cves := upstreamCVEs(d); len(cves) == 1 {
		return cves[0]
	}
	// Hydration failed or upstream is unexpected: the ID itself names the CVE.
	return id[len(p):]
}

// normalizeVulnIDs maps the vuln IDs OSV returned for one package query to
// the findings to emit, in input order, without duplicate finding IDs.
func normalizeVulnIDs(ids []string, details map[string]vulnDetail) []normalizedVuln {
	covered := map[string]bool{}
	for _, id := range ids {
		if cve := distroRecordCVE(id, details[id]); cve != "" {
			covered[cve] = true
		}
	}
	out := make([]normalizedVuln, 0, len(ids))
	emitted := map[string]bool{}
	emit := func(osvID, findingID string) {
		if emitted[findingID] {
			return
		}
		emitted[findingID] = true
		out = append(out, normalizedVuln{osvID: osvID, findingID: findingID})
	}
	for _, id := range ids {
		d := details[id]
		if cve := distroRecordCVE(id, d); cve != "" {
			emit(id, cve)
			continue
		}
		if _, ok := hasAnyPrefix(id, rollupPrefixes); ok {
			emitRollup(id, d, covered, emit)
			continue
		}
		emit(id, id)
	}
	return out
}

// emitRollup handles a DSA/DLA/DTSA/USN roll-up. Its upstream[] lists CVE IDs
// and the matching distro per-CVE record IDs. Every entry is classified:
//   - "CVE-X" or "<DISTRO>-CVE-X": the CVE X;
//   - anything else: an advisory the per-CVE records cannot stand for.
//
// The roll-up is dropped only when it names at least one CVE, every entry is a
// CVE and every CVE is covered by a per-CVE record of the same query. It is
// stored as its CVE when it names exactly one CVE and nothing else, and under
// its own ID otherwise (a possible duplicate, never a lost advisory).
func emitRollup(id string, d vulnDetail, covered map[string]bool, emit func(osvID, findingID string)) {
	cves := map[string]bool{}
	other := false
	for _, u := range d.Upstream {
		switch {
		case strings.HasPrefix(u, "CVE-"):
			cves[u] = true
		default:
			if p, ok := hasAnyPrefix(u, distroCVEPrefixes); ok && strings.HasPrefix(u[len(p):], "CVE-") {
				cves[u[len(p):]] = true
			} else {
				other = true
			}
		}
	}
	allCovered := len(cves) > 0 && !other
	for c := range cves {
		if !covered[c] {
			allCovered = false
			break
		}
	}
	switch {
	case allCovered:
		// the per-CVE records already report every CVE
	case len(cves) == 1 && !other:
		for c := range cves {
			emit(id, c)
		}
	default:
		emit(id, id)
	}
}
