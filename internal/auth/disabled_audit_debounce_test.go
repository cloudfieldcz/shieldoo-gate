package auth

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestDisabledAuditDebouncer_Allow_OncePerKeyPerInterval(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	d := newDisabledAuditDebouncer(time.Minute)
	d.now = func() time.Time { return now }
	a := disabledAuditKey{projectID: 1, identity: "h1"}
	b := disabledAuditKey{projectID: 1, identity: "h2"}

	assert.True(t, d.allow(a))
	assert.False(t, d.allow(a))
	assert.True(t, d.allow(b), "another identity is its own key")
	now = now.Add(time.Minute)
	assert.True(t, d.allow(a), "allowed again after the interval")
}

func TestDisabledAuditDebouncer_Forget_AllowsNextWrite(t *testing.T) {
	d := newDisabledAuditDebouncer(time.Minute)
	k := disabledAuditKey{projectID: 2, identity: "h"}
	assert.True(t, d.allow(k))
	d.forget(k)
	assert.True(t, d.allow(k))
}

func TestDisabledAuditDebouncer_Full_EvictsOldest(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	d := newDisabledAuditDebouncer(time.Hour)
	d.maxEntries = 2
	d.now = func() time.Time { return now }
	k1 := disabledAuditKey{projectID: 1}
	k2 := disabledAuditKey{projectID: 2}
	k3 := disabledAuditKey{projectID: 3}
	assert.True(t, d.allow(k1))
	now = now.Add(time.Second)
	assert.True(t, d.allow(k2))
	now = now.Add(time.Second)
	assert.True(t, d.allow(k3))
	assert.Len(t, d.last, 2)
	assert.True(t, d.allow(k1), "the oldest key was evicted")
}
