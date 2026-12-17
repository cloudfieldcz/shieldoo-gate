package alert

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSMTP is a minimal plaintext SMTP server that records one transaction.
type fakeSMTP struct {
	ln    net.Listener
	mu    sync.Mutex
	from  string
	rcpts []string
	data  string
	done  chan struct{}
	// dropOnQuit closes the connection on QUIT without replying, after DATA was accepted.
	dropOnQuit bool
}

func startFakeSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	f := &fakeSMTP{ln: ln, done: make(chan struct{})}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve() {
	conn, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	defer close(f.done)
	r := bufio.NewReader(conn)
	write := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
	write("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(cmd)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			write("250 fake")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			f.mu.Lock()
			f.from = strings.Trim(cmd[len("MAIL FROM:"):], "<> ")
			f.mu.Unlock()
			write("250 ok")
		case strings.HasPrefix(upper, "RCPT TO:"):
			f.mu.Lock()
			f.rcpts = append(f.rcpts, strings.Trim(cmd[len("RCPT TO:"):], "<> "))
			f.mu.Unlock()
			write("250 ok")
		case upper == "DATA":
			write("354 go ahead")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			write("250 queued")
		case upper == "QUIT":
			f.mu.Lock()
			drop := f.dropOnQuit
			f.mu.Unlock()
			if drop {
				return
			}
			write("221 bye")
			return
		default:
			write("250 ok")
		}
	}
}

func TestSMTPTransport_Send_DeliversToGivenRecipients(t *testing.T) {
	srv := startFakeSMTP(t)
	tr := NewSMTPTransport(SMTPConfig{Host: "127.0.0.1", Port: srv.port(), From: "gate@example.com"})

	err := tr.Send(context.Background(), []string{"a@example.com", "b@example.com"}, "Hello", "line one\nline two\n")
	require.NoError(t, err)

	select {
	case <-srv.done:
	case <-time.After(5 * time.Second):
		t.Fatal("fake SMTP server did not finish")
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	assert.Equal(t, "gate@example.com", srv.from)
	assert.Equal(t, []string{"a@example.com", "b@example.com"}, srv.rcpts)
	assert.Contains(t, srv.data, "Subject: Hello\r\n")
	assert.Contains(t, srv.data, "To: a@example.com, b@example.com\r\n")
	assert.Contains(t, srv.data, "line one")
}

func TestSMTPTransport_Send_QuitFailsAfterDataAccepted_ReturnsNil(t *testing.T) {
	srv := startFakeSMTP(t)
	srv.mu.Lock()
	srv.dropOnQuit = true
	srv.mu.Unlock()
	tr := NewSMTPTransport(SMTPConfig{Host: "127.0.0.1", Port: srv.port(), From: "gate@example.com"})

	// The server accepted the message (250 after DATA); a dropped QUIT must not turn
	// into a delivery error, or the caller would retry and mail it twice.
	err := tr.Send(context.Background(), []string{"a@example.com"}, "Hello", "body\n")
	require.NoError(t, err)

	select {
	case <-srv.done:
	case <-time.After(5 * time.Second):
		t.Fatal("fake SMTP server did not finish")
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	assert.Contains(t, srv.data, "Subject: Hello\r\n")
}

func TestSMTPTransport_Send_NoRecipients_ReturnsError(t *testing.T) {
	tr := NewSMTPTransport(SMTPConfig{Host: "127.0.0.1", Port: 1, From: "gate@example.com"})
	err := tr.Send(context.Background(), nil, "s", "b")
	require.Error(t, err)
}

func TestBuildMIME_HeaderInjection_StripsLineBreaks(t *testing.T) {
	msg := string(buildMIME("from@example.com", []string{"to@example.com"}, "evil\r\nBcc: x@evil.test", "body"))
	assert.NotContains(t, msg, "\r\nBcc:")
	assert.Contains(t, msg, "Subject: evil  Bcc: x@evil.test\r\n")
}

func TestBuildMIME_NonASCIISubject_RFC2047Encoded(t *testing.T) {
	msg := string(buildMIME("from@example.com", []string{"to@example.com"}, "Zranitelnost v projektu žluťoučký", "body"))
	assert.Contains(t, msg, "Subject: =?utf-8?q?")
	assert.NotContains(t, msg, "žluťoučký")
}

func TestBuildMIME_ASCIISubject_Unchanged(t *testing.T) {
	msg := string(buildMIME("from@example.com", []string{"to@example.com"}, "plain subject", "body"))
	assert.Contains(t, msg, "Subject: plain subject\r\n")
}
