package config

import (
	"io"
	"net"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// blackholeProxy forwards TCP to target until blackhole is set; from then on
// it keeps every connection open but drops all bytes in both directions — a
// half-open connection as seen by the client.
type blackholeProxy struct {
	ln        net.Listener
	blackhole atomic.Bool
}

func newBlackholeProxy(t *testing.T, target string) *blackholeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &blackholeProxy{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			t.Cleanup(func() { c.Close(); s.Close() })
			go p.pipe(s, c)
			go p.pipe(c, s)
		}
	}()
	return p
}

func (p *blackholeProxy) pipe(dst io.Writer, src io.Reader) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return
		}
		if p.blackhole.Load() {
			continue
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			return
		}
	}
}

// FA5 review: the polling queries used context.Background(), so a half-open
// lock connection could block a replica's startup past the overall timeout.
func TestWithPostgresMigrationLock_HalfOpenConnection_ReturnsByDeadline(t *testing.T) {
	runHalfOpenLockTest(t, nil)
}

// lib/pq sets its own socket deadline for connect_timeout and clears it to
// zero after the startup handshake; that must not drop the lock-wait bound
// (security review of #406, Refs #408).
func TestWithPostgresMigrationLock_HalfOpenWithConnectTimeout_ReturnsByDeadline(t *testing.T) {
	runHalfOpenLockTest(t, map[string]string{"connect_timeout": "5"})
}

func runHalfOpenLockTest(t *testing.T, params map[string]string) {
	dsn := os.Getenv("SGW_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SGW_TEST_POSTGRES_DSN not set")
	}
	// Another session holds the lock, so the caller keeps polling.
	held := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- withPostgresMigrationLock(dsn, time.Minute, func() error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	defer func() {
		close(release)
		require.NoError(t, <-firstDone)
	}()

	u, err := url.Parse(dsn)
	require.NoError(t, err)
	proxy := newBlackholeProxy(t, u.Host)
	u.Host = proxy.ln.Addr().String()
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()

	// The first poll goes through; then the connection turns half-open.
	time.AfterFunc(700*time.Millisecond, func() { proxy.blackhole.Store(true) })

	const timeout = 4 * time.Second
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- withPostgresMigrationLock(u.String(), timeout, func() error { return nil })
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out")
		assert.Less(t, time.Since(start), timeout+5*time.Second)
	case <-time.After(timeout + 20*time.Second):
		t.Fatal("withPostgresMigrationLock hung on a half-open connection past its deadline")
	}
}

func TestBoundedConn_Clamp_ZeroAndLaterBecomeDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	deadline := time.Now().Add(time.Hour)
	c := &boundedConn{Conn: a, deadline: deadline, bounded: true}
	defer c.Close()

	assert.Equal(t, deadline, c.clamp(time.Time{}), "clearing the deadline keeps the bound")
	assert.Equal(t, deadline, c.clamp(deadline.Add(time.Minute)), "a later deadline is clamped")
	earlier := deadline.Add(-time.Minute)
	assert.Equal(t, earlier, c.clamp(earlier), "an earlier deadline is kept")
	require.NoError(t, c.SetDeadline(time.Time{}))

	c.unbound()
	assert.True(t, c.clamp(time.Time{}).IsZero(), "after unbound a zero deadline is allowed")
}

func TestBoundedConn_PastDeadline_ReadFailsDespiteZeroReset(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := &boundedConn{Conn: a, deadline: time.Now().Add(100 * time.Millisecond), bounded: true}
	defer c.Close()
	require.NoError(t, c.SetDeadline(time.Time{})) // what lib/pq does after startup
	start := time.Now()
	_, err := c.Read(make([]byte, 1))
	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second)
}
