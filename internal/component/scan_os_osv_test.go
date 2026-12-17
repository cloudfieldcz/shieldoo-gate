package component_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/component"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest/osv"
)

// fixedManifestScanner stands in for the Trivy manifest scanner.
type fixedManifestScanner struct {
	name     string
	findings []manifest.Finding
}

func (f *fixedManifestScanner) Name() string                      { return f.name }
func (f *fixedManifestScanner) Version() string                   { return "test" }
func (f *fixedManifestScanner) HealthCheck(context.Context) error { return nil }
func (f *fixedManifestScanner) Scan(context.Context, manifest.Manifest) (manifest.ScanOutcome, error) {
	return manifest.ScanOutcome{Findings: f.findings, Status: "ok"}, nil
}

// End to end through the real OSV scanner, aggregator and ScanService: OSV's
// DEBIAN-CVE-2024-0727 record for openssl (source of libssl3) and Trivy's
// CVE-2024-0727 on libssl3 become one finding detected by both, and an
// existing CVE-2024-0727 ignore on libssl3 suppresses it.
func TestScanServiceRun_OSVDistroRecordAndTrivy_OneFindingSuppressedByCVEIgnore(t *testing.T) {
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct{ Name, Ecosystem string } `json:"package"`
					Version string                           `json:"version"`
				} `json:"queries"`
			}
			require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				results[i] = map[string]any{}
				if q.Package.Ecosystem == "Debian:12" && q.Package.Name == "openssl" && q.Version == "3.0.11-1~deb12u2" {
					results[i]["vulns"] = []map[string]string{{"id": "DEBIAN-CVE-2024-0727"}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case strings.HasPrefix(r.URL.Path, "/v1/vulns/DEBIAN-CVE-2024-0727"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "DEBIAN-CVE-2024-0727", "upstream": []string{"CVE-2024-0727"},
				"affected": []map[string]any{{
					"package": map[string]string{"name": "openssl", "ecosystem": "Debian:12"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}}}},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer osvSrv.Close()

	trivy := &fixedManifestScanner{name: "trivy", findings: []manifest.Finding{{
		CVEID: "CVE-2024-0727", PackageName: "libssl3", PackageVersion: "3.0.11-1~deb12u2",
		Ecosystem: "debian", Severity: scanner.SeverityMedium, CVSSScore: 5.5,
	}}}
	engine := manifest.NewEngine([]manifest.ManifestScanner{
		osv.New(osv.Config{APIURL: osvSrv.URL, Timeout: 2 * time.Second}), trivy,
	}, 10*time.Second)

	db := newTestDB(t)
	blobs := newMemBlobStore()
	store := component.NewStore(db)
	ctx := context.Background()

	res, err := db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, 'debian-image', 'docker', 1)`)
	require.NoError(t, err)
	componentID, err := res.LastInsertId()
	require.NoError(t, err)
	body := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	  {"type":"library","name":"libssl3","version":"3.0.11-1~deb12u2",
	   "purl":"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl&distro=debian-12"}]}`)
	sum := sha256.Sum256(body)
	path := "sboms/components/debian-image.json"
	require.NoError(t, blobs.PutBlob(ctx, path, body))
	res, err = db.Exec(
		`INSERT INTO scan_runs
		   (component_id, trigger, status, sbom_blob_path, sbom_size_bytes, sbom_format,
		    sbom_sha256, started_at, scanner_status, critical_count, high_count,
		    medium_count, low_count, new_critical_count, new_high_count, component_count)
		 VALUES (?, 'upload', 'pending', ?, ?, 'cyclonedx-json', ?,
		         datetime('now'), '', 0, 0, 0, 0, 0, 0, 1)`,
		componentID, path, len(body), hex.EncodeToString(sum[:]))
	require.NoError(t, err)
	runID, err := res.LastInsertId()
	require.NoError(t, err)

	_, err = store.CreateIgnore(ctx, &component.Ignore{
		ComponentID: componentID, CVEID: "CVE-2024-0727", PackageName: "libssl3",
		Reason: "accepted risk", CreatedByEmail: "ops@example.com",
	})
	require.NoError(t, err)

	svc := component.NewScanService(component.ScanServiceConfig{}, component.ScanServiceDeps{
		DB: db, Store: store, Blob: blobs,
		Scanner: &component.ManifestScanInvoker{Engine: engine},
	})
	require.NoError(t, svc.Run(ctx, runID))

	rows, err := store.FindingsByRun(ctx, runID)
	require.NoError(t, err)
	require.Len(t, rows, 1, "OSV and Trivy report the same CVE once")
	f := rows[0]
	assert.Equal(t, "CVE-2024-0727", f.CVEID)
	assert.Equal(t, "libssl3", f.PackageName)
	assert.JSONEq(t, `["osv","trivy"]`, f.DetectedBy)
	assert.True(t, f.IsSuppressed, "the existing CVE ignore covers the OSV OS finding")
	assert.Equal(t, "3.0.13-1~deb12u1", f.FixedVersion)
}
