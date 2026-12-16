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
