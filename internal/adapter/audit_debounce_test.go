package adapter

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestAuditDebouncer_SameKeyWithinInterval_AllowsOnce(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	d := newAuditDebouncer(time.Hour)
	d.now = func() time.Time { return now }
	k := servedOverrideKey{artifactID: "npm:evil:1.0.0", projectID: 1, overrideID: 7}

	assert.True(t, d.allow(k), "first serve audits")
	assert.False(t, d.allow(k), "repeat within the interval is skipped")
	assert.True(t, d.allow(servedOverrideKey{artifactID: k.artifactID, projectID: 2, overrideID: 7}), "other project audits")
	assert.True(t, d.allow(servedOverrideKey{artifactID: k.artifactID, projectID: 1, overrideID: 8}), "other override audits")
	assert.True(t, d.allow(servedOverrideKey{artifactID: "npm:other:1.0.0", projectID: 1, overrideID: 7}), "other artifact audits")

	now = now.Add(59 * time.Minute)
	assert.False(t, d.allow(k))
	now = now.Add(time.Minute)
	assert.True(t, d.allow(k), "audits again after the interval")
}

func TestAuditDebouncer_Forget_AllowsAgain(t *testing.T) {
	d := newAuditDebouncer(time.Hour)
	k := servedOverrideKey{artifactID: "a", projectID: 1, overrideID: 1}
	assert.True(t, d.allow(k))
	d.forget(k)
	assert.True(t, d.allow(k), "a failed audit write does not suppress the next one")
}

func TestAuditDebouncer_ConcurrentSameKey_AllowsExactlyOnce(t *testing.T) {
	d := newAuditDebouncer(time.Hour)
	k := servedOverrideKey{artifactID: "a", projectID: 1, overrideID: 1}
	var allowed int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if d.allow(k) {
				atomic.AddInt64(&allowed, 1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int64(1), allowed)
}

func TestAuditDebouncer_StaleEntries_ArePruned(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	d := newAuditDebouncer(time.Hour)
	d.now = func() time.Time { return now }
	d.maxEntries = 4
	for i := int64(0); i < 4; i++ {
		d.allow(servedOverrideKey{artifactID: "a", projectID: i, overrideID: 1})
	}
	now = now.Add(2 * time.Hour)
	d.allow(servedOverrideKey{artifactID: "b", projectID: 1, overrideID: 1})
	assert.Len(t, d.last, 1, "entries older than the interval are dropped when the map is full")
}
