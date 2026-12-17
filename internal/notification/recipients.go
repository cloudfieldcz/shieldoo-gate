// Package notification sends per-project e-mail notifications about new CRITICAL
// vulnerabilities found by the scheduled rescan (see docs/vuln-notifications.md).
package notification

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/cloudfieldcz/shieldoo-gate/internal/config"
)

// MaxRecipientsPerProject caps one project's list; the notification is a team inbox, not a mailing list.
const MaxRecipientsPerProject = 20

// maxAddressLen is the RFC 5321 path limit.
const maxAddressLen = 254

var (
	// ErrInvalidRecipient is returned for an entry that is not one bare e-mail address.
	ErrInvalidRecipient = errors.New("invalid e-mail address")
	// ErrTooManyRecipients is returned when the list exceeds MaxRecipientsPerProject.
	ErrTooManyRecipients = fmt.Errorf("at most %d recipients per project", MaxRecipientsPerProject)
)

// NormalizeRecipients validates a recipient list and returns it trimmed, lower-cased,
// deduplicated and sorted. Blank entries are dropped. Each entry must be a single bare
// address: no display name, no list, no line breaks.
func NormalizeRecipients(raw []string) ([]string, error) {
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		addr := strings.ToLower(strings.TrimSpace(r))
		if addr == "" {
			continue
		}
		if err := validateAddress(addr); err != nil {
			return nil, fmt.Errorf("%w: %q", ErrInvalidRecipient, strings.TrimSpace(r))
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	if len(out) > MaxRecipientsPerProject {
		return nil, ErrTooManyRecipients
	}
	sort.Strings(out)
	return out, nil
}

func validateAddress(addr string) error {
	if len(addr) > maxAddressLen || strings.ContainsAny(addr, "\r\n,;<> ") {
		return ErrInvalidRecipient
	}
	parsed, err := mail.ParseAddress(addr)
	if err != nil || parsed.Name != "" || parsed.Address != addr {
		return ErrInvalidRecipient
	}
	at := strings.LastIndex(addr, "@")
	if at <= 0 || at == len(addr)-1 {
		return ErrInvalidRecipient
	}
	return nil
}

// RecipientStore persists project_notification_recipients.
type RecipientStore struct {
	db *config.GateDB
}

// NewRecipientStore constructs a RecipientStore.
func NewRecipientStore(db *config.GateDB) *RecipientStore {
	return &RecipientStore{db: db}
}

// List returns the project's recipients, sorted. Unknown projects yield an empty list.
func (s *RecipientStore) List(ctx context.Context, projectID int64) ([]string, error) {
	out := []string{}
	if err := s.db.SelectContext(ctx, &out,
		`SELECT email FROM project_notification_recipients WHERE project_id = ? ORDER BY email`,
		projectID); err != nil {
		return nil, fmt.Errorf("notification: listing recipients for project %d: %w", projectID, err)
	}
	return out, nil
}

// Replace sets the project's recipient list to emails (already normalized) and reports
// how many addresses were added and removed.
func (s *RecipientStore) Replace(ctx context.Context, projectID int64, emails []string, actor string) (added, removed int, err error) {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("notification: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Take the write lock with the first statement: on SQLite (WAL) a
	// transaction that reads before it writes fails with
	// SQLITE_BUSY_SNAPSHOT when another writer commits in between; a leading
	// write waits for the lock (busy_timeout) instead. It matches no row.
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM project_notification_recipients WHERE project_id = ? AND email = ''`, projectID); err != nil {
		return 0, 0, fmt.Errorf("notification: taking write lock: %w", err)
	}

	var current []string
	if err := tx.SelectContext(ctx, &current,
		tx.Rebind(`SELECT email FROM project_notification_recipients WHERE project_id = ?`), projectID); err != nil {
		return 0, 0, fmt.Errorf("notification: reading recipients: %w", err)
	}
	want := make(map[string]struct{}, len(emails))
	for _, e := range emails {
		want[e] = struct{}{}
	}
	have := make(map[string]struct{}, len(current))
	for _, e := range current {
		have[e] = struct{}{}
		if _, keep := want[e]; keep {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM project_notification_recipients WHERE project_id = ? AND email = ?`,
			projectID, e); err != nil {
			return 0, 0, fmt.Errorf("notification: removing recipient: %w", err)
		}
		removed++
	}
	now := time.Now().UTC()
	for _, e := range emails {
		if _, exists := have[e]; exists {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO project_notification_recipients (project_id, email, created_at, created_by)
			 VALUES (?, ?, ?, ?)`,
			projectID, e, now, actor); err != nil {
			return 0, 0, fmt.Errorf("notification: adding recipient: %w", err)
		}
		added++
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("notification: commit: %w", err)
	}
	return added, removed, nil
}
