package scanner

import (
	"context"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recordingScanner records the artifact each Scan call received.
type recordingScanner struct {
	mockScanner
	mu   sync.Mutex
	seen []Artifact
}

func newRecordingScanner(name string, ecos ...Ecosystem) *recordingScanner {
	r := &recordingScanner{}
	r.name = name
	r.ecosystems = ecos
	r.scanFn = func(_ context.Context, a Artifact) (ScanResult, error) {
		r.mu.Lock()
		r.seen = append(r.seen, a)
		r.mu.Unlock()
		return ScanResult{Verdict: VerdictClean, Confidence: 1, ScannerID: name}, nil
	}
	return r
}

func allEcosystems() []Ecosystem {
	return []Ecosystem{EcosystemPyPI, EcosystemNPM, EcosystemDocker, EcosystemNuGet, EcosystemMaven, EcosystemRubyGems, EcosystemGo}
}

func sortedNames(names []string) []string {
	out := append([]string(nil), names...)
	sort.Strings(out)
	return out
}

// An artifact from an extra upstream index carries `<eco>__<index>`. It must
// get exactly the scanner set of its base ecosystem, for every ecosystem that
// supports extra indexes.
func TestEngine_ScanAll_NamespacedEcosystem_RunsBaseEcosystemScanners(t *testing.T) {
	for _, base := range []Ecosystem{EcosystemPyPI, EcosystemNPM, EcosystemNuGet, EcosystemMaven, EcosystemRubyGems, EcosystemGo} {
		t.Run(string(base), func(t *testing.T) {
			matching := newRecordingScanner("matching", base)
			other := newRecordingScanner("other", EcosystemDocker)
			everything := newRecordingScanner("everything", allEcosystems()...)
			engine := NewEngine([]Scanner{matching, other, everything}, time.Second, 0)

			plain, err := engine.ScanAll(context.Background(), Artifact{ID: string(base) + ":pkg:1.0", Ecosystem: base, Name: "pkg"})
			require.NoError(t, err)
			namespaced, err := engine.ScanAll(context.Background(), Artifact{ID: string(base) + "__private:pkg:1.0", Ecosystem: base + "__private", Name: "pkg"})
			require.NoError(t, err)

			assert.Equal(t, sortedNames(plain.Expected), sortedNames(namespaced.Expected))
			assert.ElementsMatch(t, []string{"matching", "everything"}, namespaced.Expected)
			assert.Len(t, namespaced.Results, 2)
			assert.Empty(t, namespaced.Errored)
		})
	}
}

// Scanners get the base ecosystem (external lookups and the bridge speak
// only base names); the ID and StoredEcosystem keep the namespaced form.
func TestEngine_ScanAll_NamespacedEcosystem_ScannerGetsBaseEcosystem(t *testing.T) {
	rec := newRecordingScanner("rec", EcosystemNPM)
	engine := NewEngine([]Scanner{rec}, time.Second, 0)

	_, err := engine.ScanAll(context.Background(), Artifact{ID: "npm__private:pkg:1.0", Ecosystem: "npm__private", Name: "pkg"})
	require.NoError(t, err)

	require.Len(t, rec.seen, 1)
	got := rec.seen[0]
	assert.Equal(t, EcosystemNPM, got.Ecosystem)
	assert.Equal(t, Ecosystem("npm__private"), got.StoredEcosystem())
	assert.Equal(t, "npm__private:pkg:1.0", got.ID)
}

func TestArtifact_StoredEcosystem_BareArtifact_ReturnsEcosystem(t *testing.T) {
	assert.Equal(t, EcosystemPyPI, Artifact{Ecosystem: EcosystemPyPI}.StoredEcosystem())
}

// Required-scanner semantics apply to a namespaced artifact exactly as to
// its base ecosystem: a required scanner error is recorded, and a required
// scanner cannot be excluded.
func TestEngine_ScanAll_NamespacedEcosystem_RequiredScannerSemanticsApply(t *testing.T) {
	failing := &mockScanner{
		name:       "guarddog",
		ecosystems: []Ecosystem{EcosystemPyPI},
		scanFn: func(_ context.Context, _ Artifact) (ScanResult, error) {
			return ScanResult{}, NewScanError(ErrKindTerminal, assert.AnError)
		},
	}
	engine := NewEngine([]Scanner{failing}, time.Second, 0,
		WithCriticality(map[string]Criticality{"guarddog": CriticalityRequired}))

	report, err := engine.ScanAll(context.Background(), Artifact{Ecosystem: "pypi__corp"}, "guarddog")
	require.NoError(t, err)
	assert.Equal(t, []string{"guarddog"}, report.Expected)
	require.Contains(t, report.Errored, "guarddog")
	assert.Equal(t, ErrKindTerminal, report.Errored["guarddog"].Kind)
}

// Fail closed: an ecosystem the engine cannot map to a known base ecosystem
// must never come back as a clean, empty report.
func TestEngine_ScanAll_UnknownEcosystem_FailsClosed(t *testing.T) {
	rec := newRecordingScanner("rec", allEcosystems()...)
	engine := NewEngine([]Scanner{rec}, time.Second, 0)

	for _, eco := range []Ecosystem{"NPM", "npm_private", "npm-private", "unknown", "__private"} {
		t.Run(string(eco), func(t *testing.T) {
			report, err := engine.ScanAll(context.Background(), Artifact{ID: string(eco) + ":pkg:1.0", Ecosystem: eco, Name: "pkg"})
			require.Error(t, err)
			assert.Contains(t, report.Expected, EngineScannerName)
			require.Contains(t, report.Errored, EngineScannerName)
			assert.Equal(t, ErrKindTerminal, report.Errored[EngineScannerName].Kind)
			assert.Empty(t, report.Results)
		})
	}
	assert.Empty(t, rec.seen, "no scanner may run on an unmapped ecosystem")
}

// A known base ecosystem that no registered scanner supports (e.g. go with
// typosquat disabled) is not an engine fault: an empty report, no error.
func TestEngine_ScanAll_KnownEcosystemWithoutScanners_ReturnsEmptyReport(t *testing.T) {
	rec := newRecordingScanner("rec", EcosystemPyPI)
	engine := NewEngine([]Scanner{rec}, time.Second, 0)

	report, err := engine.ScanAll(context.Background(), Artifact{Ecosystem: "go__corp"})
	require.NoError(t, err)
	assert.Empty(t, report.Expected)
	assert.Empty(t, report.Errored)
}

func TestIsKnownEcosystem_BaseAndNamespaced(t *testing.T) {
	for _, eco := range allEcosystems() {
		assert.True(t, IsKnownEcosystem(eco), eco)
		assert.True(t, IsKnownEcosystem(eco+"__corp-1"), eco)
	}
	for _, eco := range []Ecosystem{"", "NPM", "npm_x", "npm__", "npm__A", "foo__bar", "__x"} {
		assert.False(t, IsKnownEcosystem(eco), eco)
	}
}
