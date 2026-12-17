package manifest

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// Known vectors with the scores published by the FIRST calculators
// (first.org/cvss/calculator/3.1, /4.0) and by GitHub advisories.
func TestScoreFromCVSSVector_SpecVectors_ReturnKnownScores(t *testing.T) {
	cases := []struct {
		name   string
		vector string
		want   float64
	}{
		{"v3.1 critical network RCE", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8},
		{"v3.1 scope changed max", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0},
		{"v3.1 log4shell with temporal E:H ignored", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H", 10.0},
		{"v3.1 no availability impact", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1},
		{"v3.1 high confidentiality only", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5},
		{"v3.1 low confidentiality", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3},
		{"v3.1 high complexity low", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7},
		{"v3.1 scope changed user interaction", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N", 6.1},
		{"v3.1 local high privileges", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N", 5.6},
		{"v3.0 scope changed PR:L weight", "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4},
		{"v3.1 no impact", "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0},
		{"v3.1 metrics out of order", "CVSS:3.1/S:U/C:H/I:H/A:H/AV:N/AC:L/PR:N/UI:N", 9.8},
		{"v4.0 base all high", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{"v4.0 subsequent system high", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 9.5},
		{"v4.0 low availability", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N", 6.9},
		{"v4.0 high", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N", 8.3},
		{"v4.0 low", "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:N/VA:N/SC:L/SI:N/SA:N", 2.3},
		{"v4.0 threat metric unreported", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", 8.1},
		{"v4.0 safety environmental", "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MSI:S", 9.7},
		{"v4.0 no impact", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ScoreFromCVSSVector(c.vector)
			if err != nil {
				t.Fatalf("ScoreFromCVSSVector(%q) error: %v", c.vector, err)
			}
			if got != c.want {
				t.Errorf("ScoreFromCVSSVector(%q) = %.1f, want %.1f", c.vector, got, c.want)
			}
		})
	}
}

// testdata/cvss_reference_vectors.json holds 400 random v3.0/v3.1 and 400 random
// v4.0 vectors (v4 with threat and environmental metrics mixed in), scored by the
// Red Hat reference implementation (PyPI `cvss` 3.4, a port of the FIRST calculators).
func TestScoreFromCVSSVector_ReferenceVectors_MatchReferenceImplementation(t *testing.T) {
	raw, err := os.ReadFile("testdata/cvss_reference_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var ref map[string][]struct {
		Vector string  `json:"vector"`
		Score  float64 `json:"score"`
	}
	if err := json.Unmarshal(raw, &ref); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"v3", "v4"} {
		if len(ref[version]) < 400 {
			t.Fatalf("%s: expected at least 400 reference vectors, got %d", version, len(ref[version]))
		}
		for _, r := range ref[version] {
			got, err := ScoreFromCVSSVector(r.Vector)
			if err != nil {
				t.Errorf("%s: error: %v", r.Vector, err)
				continue
			}
			if got != r.Score {
				t.Errorf("%s = %.1f, want %.1f", r.Vector, got, r.Score)
			}
		}
	}
}

func TestScoreFromCVSSVector_InvalidVectors_ReturnError(t *testing.T) {
	for _, v := range []string{
		"",
		"9.8",
		"AV:N/AC:L/Au:N/C:P/I:P/A:P", // CVSS v2, unsupported
		"CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",                             // missing A
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",                         // invalid value
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/A:N",                     // duplicate
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",                        // trailing slash
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",                     // missing subsequent metrics
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/ZZ:X", // unknown metric
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N",      // S only valid for MSI
	} {
		if got, err := ScoreFromCVSSVector(v); err == nil {
			t.Errorf("ScoreFromCVSSVector(%q) = %.1f, want error", v, got)
		}
	}
}

func TestSeverityFromString_VendorLabels_MapToCanonical(t *testing.T) {
	cases := map[string]scanner.Severity{
		"CRITICAL":  scanner.SeverityCritical,
		"high":      scanner.SeverityHigh,
		"Important": scanner.SeverityHigh,
		"MODERATE":  scanner.SeverityMedium,
		"medium":    scanner.SeverityMedium,
		"LOW":       scanner.SeverityLow,
		"unknown":   scanner.SeverityInfo,
		"bogus":     scanner.SeverityInfo,
	}
	for in, want := range cases {
		if got := SeverityFromString(in); got != want {
			t.Errorf("SeverityFromString(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestMaxSeverity_MixedInputs_ReturnsMoreSevere(t *testing.T) {
	cases := []struct{ a, b, want scanner.Severity }{
		{scanner.SeverityInfo, scanner.SeverityCritical, scanner.SeverityCritical},
		{scanner.SeverityHigh, scanner.SeverityMedium, scanner.SeverityHigh},
		{scanner.SeverityLow, scanner.SeverityLow, scanner.SeverityLow},
	}
	for _, c := range cases {
		if got := MaxSeverity(c.a, c.b); got != c.want {
			t.Errorf("MaxSeverity(%s, %s) = %s, want %s", c.a, c.b, got, c.want)
		}
	}
}

// Supplemental metrics (S, AU, R, V, RE, U) are valid in any vector, including the
// multi-character Provider Urgency values, and never change the score. Expected
// scores are from the Red Hat reference implementation.
func TestScoreFromCVSSVector_V4SupplementalMetrics_AcceptedAndIgnored(t *testing.T) {
	cases := []struct {
		vector, base string
		want         float64
	}{
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:P/AU:Y/R:A/V:D/RE:L/U:Red",
			"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3},
		{"CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Amber",
			"CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 7.3},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P/S:N/AU:N/R:I/V:C/RE:H/U:Clear",
			"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/E:P", 5.5},
		{"CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:A/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/U:Green",
			"CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:A/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 4.1},
		{"CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:A/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/S:X/AU:X/R:X/V:X/RE:X/U:X",
			"CVSS:4.0/AV:P/AC:H/AT:N/PR:H/UI:A/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 4.1},
	}
	for _, c := range cases {
		got, err := ScoreFromCVSSVector(c.vector)
		if err != nil {
			t.Fatalf("ScoreFromCVSSVector(%q) error: %v", c.vector, err)
		}
		base, err := ScoreFromCVSSVector(c.base)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want || base != c.want {
			t.Errorf("%q = %.1f (without supplemental %.1f), want %.1f", c.vector, got, base, c.want)
		}
	}
	for _, bad := range []string{
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:Purple",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:R",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/AU:NY",
		"CVSS:4.0/AV:NA/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
	} {
		if _, err := ScoreFromCVSSVector(bad); err == nil {
			t.Errorf("ScoreFromCVSSVector(%q): want error", bad)
		}
	}
}
