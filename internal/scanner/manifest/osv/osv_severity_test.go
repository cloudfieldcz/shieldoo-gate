package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
)

// loadFixture decodes a real /v1/vulns/{id} response stored in testdata/
// (fetched from api.osv.dev; the -no-cvss file is a real GHSA with its
// severity[] array removed, the shape older GHSA records have).
func loadFixture(t *testing.T, name string) vulnDetail {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var d vulnDetail
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("decoding %s: %v", name, err)
	}
	return d
}

func TestSeverityFromOSV_RealFixtures_DerivesSeverityFromVectorsAndLabels(t *testing.T) {
	cases := []struct {
		fixture  string
		severity scanner.Severity
		score    float64
	}{
		// CVSS v3.1 scope changed + temporal E:H, GHSA label CRITICAL (log4shell).
		{"GHSA-jfh8-c2jp-5v3q", scanner.SeverityCritical, 10.0},
		// CVSS v3.1 9.1, GHSA label CRITICAL.
		{"GHSA-f82v-jwr5-mffw", scanner.SeverityCritical, 9.1},
		// CVSS v4.0 only, GHSA label CRITICAL.
		{"GHSA-2464-fhr4-w9xw", scanner.SeverityCritical, 9.5},
		// v3.1 5.3 and v4.0 6.3: the highest score wins, label MODERATE agrees.
		{"GHSA-4jqv-mc3x-m676", scanner.SeverityMedium, 6.3},
		// v3.1 scope changed 6.1, label MODERATE.
		{"GHSA-j8r2-6x86-q33q", scanner.SeverityMedium, 6.1},
		// NVD-sourced record: vector only, no database_specific.severity.
		{"CVE-2024-3094", scanner.SeverityCritical, 10.0},
		// Ubuntu record: two v3.1 vectors plus an "Ubuntu" priority label.
		{"UBUNTU-CVE-2024-3094", scanner.SeverityCritical, 10.0},
		// GHSA without CVSS: the label is the only source.
		{"GHSA-35jh-r3h4-6jhm-no-cvss", scanner.SeverityHigh, 0},
		// PyPA record with no severity information at all.
		{"PYSEC-2021-19", scanner.SeverityInfo, 0},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			sev, score := severityFromOSV(loadFixture(t, c.fixture))
			if sev != c.severity || score != c.score {
				t.Errorf("severityFromOSV(%s) = (%s, %.1f), want (%s, %.1f)", c.fixture, sev, score, c.severity, c.score)
			}
		})
	}
}

func TestSeverityFromOSV_SyntheticEntries_TakesHighestSource(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		severity scanner.Severity
		score    float64
	}{
		{"numeric string score", `{"severity":[{"type":"CVSS_V3","score":"9.8"}]}`, scanner.SeverityCritical, 9.8},
		{"numeric JSON score", `{"severity":[{"type":"CVSS_V3","score":7.5}]}`, scanner.SeverityHigh, 7.5},
		{"label above vector", `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],"database_specific":{"severity":"CRITICAL"}}`, scanner.SeverityCritical, 7.5},
		{"vector above label", `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"database_specific":{"severity":"LOW"}}`, scanner.SeverityCritical, 9.8},
		{"malformed vector falls back to label", `{"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/garbage"}],"database_specific":{"severity":"HIGH"}}`, scanner.SeverityHigh, 0},
		{"CVSS v2 vector falls back to label", `{"severity":[{"type":"CVSS_V2","score":"AV:N/AC:L/Au:N/C:P/I:P/A:P"}],"database_specific":{"severity":"MODERATE"}}`, scanner.SeverityMedium, 0},
		{"non-string database_specific severity ignored", `{"severity":[{"type":"CVSS_V3","score":"5.0"}],"database_specific":{"severity":{"level":"x"}}}`, scanner.SeverityMedium, 5.0},
		{"empty", `{}`, scanner.SeverityInfo, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var d vulnDetail
			if err := json.Unmarshal([]byte(c.body), &d); err != nil {
				t.Fatal(err)
			}
			sev, score := severityFromOSV(d)
			if sev != c.severity || score != c.score {
				t.Errorf("severityFromOSV = (%s, %.1f), want (%s, %.1f)", sev, score, c.severity, c.score)
			}
		})
	}
}

// A full Scan against an OSV stand-in that serves a real advisory must report
// CRITICAL. The querybatch answer also carries a database_specific object, which
// must not break decoding of the batch.
func TestOSVManifestScanner_Scan_RealCVSSVector_ReportsCritical(t *testing.T) {
	detail, err := os.ReadFile("testdata/GHSA-jfh8-c2jp-5v3q.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-jfh8-c2jp-5v3q","modified":"2024-01-01T00:00:00Z","database_specific":{"severity":"CRITICAL"}}]}]}`))
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/"):
			_, _ = w.Write(detail)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sbom := []byte(`{"bomFormat":"CycloneDX","components":[{"name":"org.apache.logging.log4j:log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","type":"library"}]}`)
	s := New(Config{APIURL: srv.URL, Timeout: 2 * time.Second})
	out, err := s.Scan(context.Background(), manifest.Manifest{SBOMBytes: sbom})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if out.Status != "ok" || len(out.Findings) != 1 {
		t.Fatalf("expected status ok with 1 finding, got %s with %d (err %v)", out.Status, len(out.Findings), out.Error)
	}
	f := out.Findings[0]
	if f.Severity != scanner.SeverityCritical || f.CVSSScore != 10.0 {
		t.Errorf("finding = (%s, %.1f), want (CRITICAL, 10.0)", f.Severity, f.CVSSScore)
	}
}

// A non-finite or out-of-range numeric score must be ignored, in string and
// JSON-number form, without poisoning the maximum of the valid entries or
// failing decoding of the record.
func TestSeverityFromOSV_InvalidNumericScores_Ignored(t *testing.T) {
	valid := `{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`
	for _, bad := range []string{
		`"NaN"`, `"nan"`, `"Inf"`, `"+Inf"`, `"-Inf"`, `"1e999"`, `"-1"`, `"11"`, `"10.1"`,
		`1e999`, `-1`, `11`, `-1e999`,
	} {
		t.Run(bad, func(t *testing.T) {
			body := `{"id":"GHSA-test","severity":[{"type":"CVSS_V3","score":` + bad + `},` + valid + `,{"type":"CVSS_V3","score":` + bad + `}]}`
			var d vulnDetail
			if err := json.Unmarshal([]byte(body), &d); err != nil {
				t.Fatalf("decoding: %v", err)
			}
			sev, score := severityFromOSV(d)
			if sev != scanner.SeverityCritical || score != 9.8 {
				t.Errorf("severityFromOSV = (%s, %v), want (CRITICAL, 9.8)", sev, score)
			}
			if _, err := json.Marshal(score); err != nil {
				t.Errorf("score %v not JSON-encodable: %v", score, err)
			}

			only := `{"id":"GHSA-test","severity":[{"type":"CVSS_V3","score":` + bad + `}]}`
			d = vulnDetail{}
			if err := json.Unmarshal([]byte(only), &d); err != nil {
				t.Fatalf("decoding: %v", err)
			}
			if sev, score := severityFromOSV(d); sev != scanner.SeverityInfo || score != 0 {
				t.Errorf("only invalid score: severityFromOSV = (%s, %v), want (INFO, 0)", sev, score)
			}
		})
	}
}

func TestValidScore_Boundaries_AcceptsOnlyFiniteZeroToTen(t *testing.T) {
	for in, want := range map[string]bool{
		"0": true, "10": true, "9.8": true, "10.0": true,
		"-0.1": false, "10.01": false, "NaN": false, "Inf": false, "1e999": false, "x": false,
	} {
		if _, ok := validScore(in); ok != want {
			t.Errorf("validScore(%q) ok = %v, want %v", in, ok, want)
		}
	}
}
