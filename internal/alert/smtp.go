package alert

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

// DefaultSMTPTimeout bounds one SMTP transaction when the caller's context has no deadline.
const DefaultSMTPTimeout = 30 * time.Second

// SMTPConfig is the connection setup shared by every e-mail producer.
type SMTPConfig struct {
	Host          string
	Port          int
	From          string
	Username      string
	Password      string
	UseTLS        bool // implicit TLS (SMTPS); port 465 implies it
	TLSSkipVerify bool
}

// SMTPTransport sends one plain-text message per call to an explicit recipient list.
// EmailSender (the global alert digest) and per-project notifications both use it.
type SMTPTransport struct {
	cfg SMTPConfig
}

// NewSMTPTransport builds a transport. It does not connect until Send.
func NewSMTPTransport(cfg SMTPConfig) *SMTPTransport {
	return &SMTPTransport{cfg: cfg}
}

// Send delivers subject/body to the recipients in a single SMTP transaction.
func (t *SMTPTransport) Send(ctx context.Context, to []string, subject, body string) error {
	if len(to) == 0 {
		return errors.New("smtp transport: no recipients")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultSMTPTimeout)
		defer cancel()
	}

	addr := net.JoinHostPort(t.cfg.Host, fmt.Sprintf("%d", t.cfg.Port))
	tlsCfg := &tls.Config{
		ServerName:         t.cfg.Host,
		InsecureSkipVerify: t.cfg.TLSSkipVerify, //nolint:gosec // user-configured
	}

	var conn net.Conn
	var err error
	if t.cfg.Port == 465 || t.cfg.UseTLS {
		d := &tls.Dialer{Config: tlsCfg}
		conn, err = d.DialContext(ctx, "tcp", addr)
	} else {
		var d net.Dialer
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp transport: dial %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	client, err := smtp.NewClient(conn, t.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp transport: new client: %w", err)
	}
	defer client.Close()

	if !(t.cfg.Port == 465 || t.cfg.UseTLS) {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err = client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp transport: STARTTLS: %w", err)
			}
		}
	}

	if t.cfg.Username != "" {
		auth := smtp.PlainAuth("", t.cfg.Username, t.cfg.Password, t.cfg.Host)
		if err = client.Auth(auth); err != nil {
			return fmt.Errorf("smtp transport: auth: %w", err)
		}
	}

	if err = client.Mail(t.cfg.From); err != nil {
		return fmt.Errorf("smtp transport: MAIL FROM: %w", err)
	}
	for _, rcpt := range to {
		if err = client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp transport: RCPT TO: %w", err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp transport: DATA: %w", err)
	}
	if _, err = w.Write(buildMIME(t.cfg.From, to, subject, body)); err != nil {
		return fmt.Errorf("smtp transport: write body: %w", err)
	}
	if err = w.Close(); err != nil {
		return fmt.Errorf("smtp transport: close data: %w", err)
	}
	// w.Close succeeded, so the server confirmed the message (250 after DATA): it is
	// delivered. A failed QUIT must not report a delivery error, or callers that retry
	// on error (the CRITICAL notifier releases its claim) would send it twice. The
	// deferred client.Close drops the connection either way.
	if err = client.Quit(); err != nil {
		log.Debug().Err(err).Str("smtp_host", t.cfg.Host).Msg("smtp transport: QUIT failed after message was accepted")
	}
	return nil
}

// headerSafe replaces CR/LF so a value cannot start a new header line.
func headerSafe(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// buildMIME constructs a minimal RFC 5322 plain-text message.
func buildMIME(from string, to []string, subject, body string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", headerSafe(from))
	fmt.Fprintf(&b, "To: %s\r\n", headerSafe(strings.Join(to, ", ")))
	// Q-encoding (RFC 2047) leaves pure ASCII untouched.
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", headerSafe(subject)))
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return []byte(b.String())
}
