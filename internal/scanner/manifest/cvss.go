package manifest

import (
	"fmt"
	"math"
	"strings"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// SeverityFromCVSS maps a CVSS v3 base score to a scanner.Severity using the canonical
// FIRST.org thresholds: CRITICAL ≥9, HIGH ≥7, MEDIUM ≥4, LOW >0, INFO=0.
func SeverityFromCVSS(score float64) scanner.Severity {
	switch {
	case score >= 9.0:
		return scanner.SeverityCritical
	case score >= 7.0:
		return scanner.SeverityHigh
	case score >= 4.0:
		return scanner.SeverityMedium
	case score > 0:
		return scanner.SeverityLow
	}
	return scanner.SeverityInfo
}

// SeverityFromString normalizes a free-text severity label (CRITICAL/HIGH/...) into the
// canonical scanner.Severity. Unknown labels return SeverityInfo.
func SeverityFromString(raw string) scanner.Severity {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return scanner.SeverityCritical
	case "HIGH", "IMPORTANT":
		return scanner.SeverityHigh
	case "MEDIUM", "MODERATE":
		return scanner.SeverityMedium
	case "LOW":
		return scanner.SeverityLow
	case "INFO", "NEGLIGIBLE", "UNKNOWN":
		return scanner.SeverityInfo
	}
	return scanner.SeverityInfo
}

// ScoreFromCVSSVector computes the score of a CVSS v3.0, v3.1 or v4.0 vector string
// (`CVSS:3.1/AV:N/...`, `CVSS:4.0/AV:N/...`). For v3 it is the base score (temporal and
// environmental metrics in the vector are ignored); for v4 it is the CVSS-B/BT/BE score
// of the metrics present, exactly as the FIRST calculator computes it. An unsupported
// version or a malformed vector returns an error; callers then fall back to other
// severity sources.
func ScoreFromCVSSVector(vector string) (float64, error) {
	vector = strings.TrimSpace(vector)
	var (
		score float64
		err   error
	)
	switch {
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		score, err = cvss3BaseScore(vector, false)
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		score, err = cvss3BaseScore(vector, true)
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		score, err = cvss4Score(vector)
	default:
		return 0, fmt.Errorf("cvss: unsupported vector %q", vector)
	}
	if err != nil {
		return 0, err
	}
	// Defensive: the equations only see table weights, but a score outside
	// 0..10 must never reach findings, aggregation or JSON encoding.
	if math.IsNaN(score) || math.IsInf(score, 0) || score < 0 || score > 10 {
		return 0, fmt.Errorf("cvss: score %v out of range for %q", score, vector)
	}
	return score, nil
}

// parseCVSSMetrics splits `CVSS:x.y/K:V/K:V` into a metric map. Duplicate keys and
// empty or malformed fields are rejected.
func parseCVSSMetrics(vector string) (map[string]string, error) {
	parts := strings.Split(vector, "/")
	metrics := make(map[string]string, len(parts)-1)
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("cvss: malformed field %q in %q", p, vector)
		}
		if _, dup := metrics[k]; dup {
			return nil, fmt.Errorf("cvss: duplicate metric %q in %q", k, vector)
		}
		metrics[k] = v
	}
	return metrics, nil
}

// cvss3 metric weights, CVSS v3.1 specification section 7.4 (identical in v3.0).
var (
	cvss3AV  = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	cvss3AC  = map[string]float64{"L": 0.77, "H": 0.44}
	cvss3PRU = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvss3PRC = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	cvss3UI  = map[string]float64{"N": 0.85, "R": 0.62}
	cvss3CIA = map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
)

// cvss3BaseScore implements the CVSS v3.x base score equations (FIRST CVSS v3.1
// specification, section 7.1). v31 selects the v3.1 Roundup; v3.0 rounds up with a
// plain ceiling.
func cvss3BaseScore(vector string, v31 bool) (float64, error) {
	m, err := parseCVSSMetrics(vector)
	if err != nil {
		return 0, err
	}
	get := func(key string, table map[string]float64) (float64, error) {
		w, ok := table[m[key]]
		if !ok {
			return 0, fmt.Errorf("cvss: missing or invalid base metric %s in %q", key, vector)
		}
		return w, nil
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return 0, fmt.Errorf("cvss: missing or invalid base metric S in %q", vector)
	}
	prTable := cvss3PRU
	if scope == "C" {
		prTable = cvss3PRC
	}
	var w [7]float64
	for i, spec := range []struct {
		key   string
		table map[string]float64
	}{{"AV", cvss3AV}, {"AC", cvss3AC}, {"PR", prTable}, {"UI", cvss3UI}, {"C", cvss3CIA}, {"I", cvss3CIA}, {"A", cvss3CIA}} {
		if w[i], err = get(spec.key, spec.table); err != nil {
			return 0, err
		}
	}
	av, ac, pr, ui, c, i, a := w[0], w[1], w[2], w[3], w[4], w[5], w[6]

	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, nil
	}
	exploitability := 8.22 * av * ac * pr * ui
	raw := impact + exploitability
	if scope == "C" {
		raw *= 1.08
	}
	raw = math.Min(raw, 10)
	if v31 {
		return cvss31Roundup(raw), nil
	}
	return math.Ceil(raw*10) / 10, nil
}

// cvss31Roundup is the floating-point-safe Roundup from CVSS v3.1 Appendix A.
func cvss31Roundup(x float64) float64 {
	intInput := int64(math.Round(x * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000
	}
	return float64(intInput/10000+1) / 10
}

// MaxSeverity returns the more severe of a and b.
func MaxSeverity(a, b scanner.Severity) scanner.Severity {
	if severityOrder(b) > severityOrder(a) {
		return b
	}
	return a
}
