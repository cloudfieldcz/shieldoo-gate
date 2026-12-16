package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recipientsView struct {
	ProjectID       int64    `json:"project_id"`
	Recipients      []string `json:"recipients"`
	DeliveryEnabled bool     `json:"delivery_enabled"`
}

func doRecipients(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestNotificationRecipients_PutThenGet_ReturnsNormalizedList(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	srv.SetNotificationsEnabled(true)
	h := srv.Routes()
	id := seedProject(t, svc, "shop")
	path := "/api/v1/projects/" + strconv.FormatInt(id, 10) + "/notification-recipients"

	rec := doRecipients(t, h, http.MethodPut, path, `{"recipients":["Ops@Example.com","dev@example.com","ops@example.com"]}`)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = doRecipients(t, h, http.MethodGet, path, "")
	require.Equal(t, http.StatusOK, rec.Code)
	var v recipientsView
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &v))
	assert.Equal(t, id, v.ProjectID)
	assert.Equal(t, []string{"dev@example.com", "ops@example.com"}, v.Recipients)
	assert.True(t, v.DeliveryEnabled)

	var reason, meta string
	require.NoError(t, db.QueryRow(
		`SELECT reason, metadata_json FROM audit_log WHERE event_type = 'notification_recipients_changed' AND project_id = ?`, id).
		Scan(&reason, &meta))
	assert.JSONEq(t, `{"added":2,"removed":0,"total":2}`, meta)
	assert.NotContains(t, reason+meta, "@example.com", "addresses stay out of the audit log")
}

func TestNotificationRecipients_Get_EmptyProject_ReturnsEmptyArray(t *testing.T) {
	srv, _, svc := newTestServerWithProjects(t)
	h := srv.Routes()
	id := seedProject(t, svc, "shop")

	rec := doRecipients(t, h, http.MethodGet, "/api/v1/projects/"+strconv.FormatInt(id, 10)+"/notification-recipients", "")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.JSONEq(t, `{"project_id":`+strconv.FormatInt(id, 10)+`,"recipients":[],"delivery_enabled":false}`, rec.Body.String())
}

func TestNotificationRecipients_Put_InvalidAddress_Returns400(t *testing.T) {
	srv, _, svc := newTestServerWithProjects(t)
	h := srv.Routes()
	id := seedProject(t, svc, "shop")
	path := "/api/v1/projects/" + strconv.FormatInt(id, 10) + "/notification-recipients"

	rec := doRecipients(t, h, http.MethodPut, path, `{"recipients":["ops@example.com","Evil <x@evil.test>"]}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "invalid e-mail address")

	rec = doRecipients(t, h, http.MethodGet, path, "")
	assert.Contains(t, rec.Body.String(), `"recipients":[]`, "a rejected PUT changes nothing")
}

func TestNotificationRecipients_Put_MissingField_Returns400(t *testing.T) {
	srv, _, svc := newTestServerWithProjects(t)
	h := srv.Routes()
	id := seedProject(t, svc, "shop")

	rec := doRecipients(t, h, http.MethodPut, "/api/v1/projects/"+strconv.FormatInt(id, 10)+"/notification-recipients", `{}`)
	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

func TestNotificationRecipients_UnknownProject_Returns404(t *testing.T) {
	srv, _, _ := newTestServerWithProjects(t)
	h := srv.Routes()

	assert.Equal(t, http.StatusNotFound, doRecipients(t, h, http.MethodGet, "/api/v1/projects/999/notification-recipients", "").Code)
	assert.Equal(t, http.StatusNotFound,
		doRecipients(t, h, http.MethodPut, "/api/v1/projects/999/notification-recipients", `{"recipients":["a@example.com"]}`).Code)
}

func TestNotificationRecipients_Put_Unchanged_NoAuditRow(t *testing.T) {
	srv, db, svc := newTestServerWithProjects(t)
	h := srv.Routes()
	id := seedProject(t, svc, "shop")
	path := "/api/v1/projects/" + strconv.FormatInt(id, 10) + "/notification-recipients"

	require.Equal(t, http.StatusOK, doRecipients(t, h, http.MethodPut, path, `{"recipients":["a@example.com"]}`).Code)
	require.Equal(t, http.StatusOK, doRecipients(t, h, http.MethodPut, path, `{"recipients":["A@example.com"]}`).Code)

	var n int
	require.NoError(t, db.QueryRow(
		`SELECT COUNT(*) FROM audit_log WHERE event_type = 'notification_recipients_changed'`).Scan(&n))
	assert.Equal(t, 1, n)
}
