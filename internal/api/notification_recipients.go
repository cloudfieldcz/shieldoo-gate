package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/adapter"
	"github.com/cloudfieldcz/shieldoo-gate/internal/auth"
	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/notification"
)

// SetNotificationsEnabled reports whether new-critical e-mail delivery is configured
// (vuln_scan.notifications.enabled). Recipients stay editable either way.
func (s *Server) SetNotificationsEnabled(enabled bool) {
	s.notificationsEnabled = enabled
}

type notificationRecipientsView struct {
	ProjectID       int64    `json:"project_id"`
	Recipients      []string `json:"recipients"`
	DeliveryEnabled bool     `json:"delivery_enabled"`
}

type notificationRecipientsUpdate struct {
	Recipients *[]string `json:"recipients"`
}

// projectIDParam parses {id} and checks the project exists, writing 400/404/500 itself.
func (s *Server) projectIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid project id")
		return 0, false
	}
	var one int
	err = s.db.QueryRowContext(r.Context(), `SELECT 1 FROM projects WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, "project not found")
		return 0, false
	}
	if err != nil {
		log.Error().Err(err).Int64("project_id", id).Msg("api: project lookup failed")
		writeError(w, http.StatusInternalServerError, "failed to load project")
		return 0, false
	}
	return id, true
}

func (s *Server) writeRecipientsView(w http.ResponseWriter, r *http.Request, projectID int64) {
	list, err := notification.NewRecipientStore(s.db).List(r.Context(), projectID)
	if err != nil {
		log.Error().Err(err).Int64("project_id", projectID).Msg("api: list notification recipients failed")
		writeError(w, http.StatusInternalServerError, "failed to list recipients")
		return
	}
	writeJSON(w, http.StatusOK, notificationRecipientsView{
		ProjectID:       projectID,
		Recipients:      list,
		DeliveryEnabled: s.notificationsEnabled,
	})
}

// handleGetNotificationRecipients handles GET /api/v1/projects/{id}/notification-recipients.
func (s *Server) handleGetNotificationRecipients(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectIDParam(w, r)
	if !ok {
		return
	}
	s.writeRecipientsView(w, r, id)
}

// handlePutNotificationRecipients handles PUT /api/v1/projects/{id}/notification-recipients.
// The body replaces the whole list; an empty list turns notifications off for the project.
func (s *Server) handlePutNotificationRecipients(w http.ResponseWriter, r *http.Request) {
	id, ok := s.projectIDParam(w, r)
	if !ok {
		return
	}
	var req notificationRecipientsUpdate
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Recipients == nil {
		writeError(w, http.StatusBadRequest, "body must be {\"recipients\": [\"addr@example.com\", ...]}")
		return
	}
	emails, err := notification.NormalizeRecipients(*req.Recipients)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	actor := ""
	if u := auth.UserFromContext(r.Context()); u != nil {
		actor = u.Email
	}
	added, removed, err := notification.NewRecipientStore(s.db).Replace(r.Context(), id, emails, actor)
	if err != nil {
		log.Error().Err(err).Int64("project_id", id).Msg("api: replace notification recipients failed")
		writeError(w, http.StatusInternalServerError, "failed to save recipients")
		return
	}
	if added+removed > 0 {
		// Counts only: the addresses are personal data and the list itself is readable via GET.
		if err := adapter.WriteAuditLog(s.db, model.AuditEntry{
			EventType:    model.EventNotificationRecipientsChanged,
			ProjectID:    &id,
			UserEmail:    actor,
			Reason:       fmt.Sprintf("notification recipients changed: +%d -%d, %d total", added, removed, len(emails)),
			MetadataJSON: fmt.Sprintf(`{"added":%d,"removed":%d,"total":%d}`, added, removed, len(emails)),
		}); err != nil {
			log.Error().Err(err).Int64("project_id", id).Int("added", added).Int("removed", removed).
				Msg("api: audit write for notification recipients change failed")
		}
	}
	s.writeRecipientsView(w, r, id)
}
