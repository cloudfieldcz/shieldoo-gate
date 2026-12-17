package manifest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fixedScanner struct {
	name string
	out  ScanOutcome
	err  error
}

func (f *fixedScanner) Name() string                      { return f.name }
func (f *fixedScanner) Version() string                   { return "test" }
func (f *fixedScanner) HealthCheck(context.Context) error { return nil }
func (f *fixedScanner) Scan(context.Context, Manifest) (ScanOutcome, error) {
	return f.out, f.err
}

func TestEngineScanAll_FindingsComplete_OnlyWithoutReturnedError(t *testing.T) {
	e := NewEngine([]ManifestScanner{
		&fixedScanner{name: "details", out: ScanOutcome{Status: "error", FindingsComplete: true}},
		&fixedScanner{name: "failed", out: ScanOutcome{Status: "error", FindingsComplete: true}, err: errors.New("boom")},
	}, time.Second)
	outs := e.ScanAll(context.Background(), Manifest{})
	require.Len(t, outs, 2)
	assert.True(t, outs[0].FindingsComplete, "a scanner may vouch for its finding set")
	assert.False(t, outs[1].FindingsComplete, "a returned error never vouches for the finding set")
	assert.Equal(t, "error", outs[1].Status)
}
