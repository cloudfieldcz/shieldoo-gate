package component

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest/osv"
)

func TestDegradedScanners_StatusMap_ReturnsNonOKScanners(t *testing.T) {
	ids, all := degradedScanners(map[string]string{"osv": "timeout", "trivy": "ok", "x": "error"})
	assert.False(t, all)
	assert.Equal(t, map[string]bool{"osv": true, "x": true}, ids)

	ids, all = degradedScanners(map[string]string{"engine": "noop"})
	assert.False(t, all, "no scanner configured is not an outage")
	assert.Empty(t, ids)

	_, all = degradedScanners(map[string]string{"engine": "error: boom"})
	assert.True(t, all)
}

func TestSeverityRank_Ordering_CriticalHighest(t *testing.T) {
	assert.Greater(t, severityRank(SeverityCritical), severityRank(SeverityHigh))
	assert.Greater(t, severityRank(SeverityHigh), severityRank(SeverityMedium))
	assert.Greater(t, severityRank(SeverityMedium), severityRank(SeverityLow))
	assert.Greater(t, severityRank(SeverityLow), severityRank("INFO"))
}

func TestSBOMPackageSet_NamesAndPurls_LowercasedPairs(t *testing.T) {
	set, err := sbomPackageSet([]byte(`{"bomFormat":"CycloneDX","components":[
	  {"type":"library","name":"Flask","version":"1.0.0","purl":"pkg:pypi/flask@1.0.0"}]}`))
	require.NoError(t, err)
	assert.Contains(t, set, [2]string{"flask", "1.0.0"})
}

func TestUnionSorted_Overlap_Deduplicated(t *testing.T) {
	assert.Equal(t, []string{"osv", "trivy"}, unionSorted([]string{"trivy"}, []string{"osv", "trivy"}))
}

func TestIsUnknownSeverity_Placeholder_True(t *testing.T) {
	assert.True(t, isUnknownSeverity(&ScanFinding{Severity: "INFO", Summary: "severity unknown: the OSV record could not be fetched"}))
	assert.False(t, isUnknownSeverity(&ScanFinding{Severity: "INFO", Summary: "informational"}))
	assert.False(t, isUnknownSeverity(&ScanFinding{Severity: SeverityHigh, Summary: "severity unknown: x"}))
}

func TestIsUnknownSeverity_OSVPlaceholders_Recognised(t *testing.T) {
	for _, summary := range []string{osv.SummaryRecordUnfetched, osv.SummaryRecordTimedOut} {
		assert.True(t, isUnknownSeverity(&ScanFinding{Severity: "INFO", Summary: summary}), summary)
	}
}

func TestUnionSorted_BothEmpty_ReturnsEmptyNonNil(t *testing.T) {
	got := unionSorted(nil, nil)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}
