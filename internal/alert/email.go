package alert

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// Compile-time interface checks.
var (
	_ ChannelSender = (*EmailSender)(nil)
	_ io.Closer     = (*EmailSender)(nil)
)

// DefaultBatchWait is the default duration to accumulate events before
// sending a digest email.
const DefaultBatchWait = 30 * time.Second

// EmailSender accumulates alert payloads and sends them as batched
// digest emails via SMTP. It runs an internal goroutine that flushes
// accumulated events every batchWait interval.
type EmailSender struct {
	host          string
	port          int
	from          string
	to            []string
	username      string
	password      string
	useTLS        bool
	tlsSkipVerify bool
	batchWait     time.Duration

	mu      sync.Mutex
	pending []AlertPayload
	done    chan struct{}
	stopped chan struct{}

	// sendFunc overrides the actual SMTP send for testing.
	// When set, it receives the batched payloads instead of
	// connecting to a real SMTP server.
	sendFunc func([]AlertPayload) error
}

// NewEmailSender creates an EmailSender and starts its background
// batch-flush goroutine.
func NewEmailSender(
	host string,
	port int,
	from string,
	to []string,
	username, password string,
	useTLS, tlsSkipVerify bool,
	batchWait time.Duration,
) *EmailSender {
	if batchWait <= 0 {
		batchWait = DefaultBatchWait
	}

	e := &EmailSender{
		host:          host,
		port:          port,
		from:          from,
		to:            to,
		username:      username,
		password:      password,
		useTLS:        useTLS,
		tlsSkipVerify: tlsSkipVerify,
		batchWait:     batchWait,
		done:          make(chan struct{}),
		stopped:       make(chan struct{}),
	}

	go e.batchLoop()
	return e
}

// Name returns the channel name for metrics and logging.
func (e *EmailSender) Name() string {
	return "email"
}

// Send accumulates the payload for batched delivery. The actual email
// is sent when the batchWait timer fires in the background goroutine.
func (e *EmailSender) Send(_ context.Context, payload AlertPayload) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pending = append(e.pending, payload)
	return nil
}

// Close stops the background goroutine and flushes any remaining
// pending payloads. Implements io.Closer so MultiAlerter.Close()
// can shut down the batch loop.
func (e *EmailSender) Close() error {
	close(e.done)
	<-e.stopped
	return nil
}

// batchLoop runs in a goroutine, periodically flushing pending payloads.
func (e *EmailSender) batchLoop() {
	defer close(e.stopped)

	ticker := time.NewTicker(e.batchWait)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			e.flush()
		case <-e.done:
			// Final flush on shutdown.
			e.flush()
			return
		}
	}
}

// flush sends all accumulated payloads as a single digest email.
func (e *EmailSender) flush() {
	e.mu.Lock()
	if len(e.pending) == 0 {
		e.mu.Unlock()
		return
	}
	batch := e.pending
	e.pending = nil
	e.mu.Unlock()

	if e.sendFunc != nil {
		_ = e.sendFunc(batch)
		return
	}

	_ = e.sendSMTP(batch)
}

// FormatSubject builds the email subject line from a batch of payloads.
func FormatSubject(batch []AlertPayload) string {
	seen := make(map[string]bool, len(batch))
	var types []string
	for _, p := range batch {
		if !seen[p.EventType] {
			seen[p.EventType] = true
			types = append(types, p.EventType)
		}
	}
	sort.Strings(types)
	return fmt.Sprintf("[Shieldoo Gate] %d security event(s): %s",
		len(batch), strings.Join(types, ", "))
}

// FormatBody builds the plain-text email body from a batch of payloads.
// Vuln-scan event types (which carry component_id/scan_run_id/ignore_id rather
// than an artifact ID) get the EventDescription helper so the operator sees
// the relevant identifiers without parsing the raw metadata blob.
func FormatBody(batch []AlertPayload) string {
	var b strings.Builder
	b.WriteString("Shieldoo Gate Security Alert\n")
	b.WriteString("=============================\n\n")
	fmt.Fprintf(&b, "%d event(s) detected:\n\n", len(batch))

	for i, p := range batch {
		// Header line: legacy artifact events keep their existing shape; vuln-scan
		// events that have no ArtifactID get the curated EventTitle so the digest
		// stays readable when component/scan_run rows fan out alongside artifacts.
		if p.ArtifactID != "" {
			fmt.Fprintf(&b, "%d. [%s] %s\n", i+1, p.EventType, p.ArtifactID)
		} else {
			fmt.Fprintf(&b, "%d. [%s] %s\n", i+1, p.EventType, EventTitle(p.EventType))
		}
		// Reason line: keep "Reason:" prefix for back-compat with existing
		// dashboards / log scrapers, but enrich vuln-scan rows via EventDescription
		// so the FK identifiers (component_id, scan_run_id, ignore_id) appear inline.
		fmt.Fprintf(&b, "   Reason: %s\n", EventDescription(p))
		fmt.Fprintf(&b, "   Time: %s\n\n", p.Timestamp.Format(time.RFC3339))
	}

	return b.String()
}

// sendSMTP delivers the digest email via SMTP.
func (e *EmailSender) sendSMTP(batch []AlertPayload) error {
	tr := NewSMTPTransport(SMTPConfig{
		Host:          e.host,
		Port:          e.port,
		From:          e.from,
		Username:      e.username,
		Password:      e.password,
		UseTLS:        e.useTLS,
		TLSSkipVerify: e.tlsSkipVerify,
	})
	return tr.Send(context.Background(), e.to, FormatSubject(batch), FormatBody(batch))
}
