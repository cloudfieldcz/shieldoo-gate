package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func notificationsConfig() *Config {
	cfg := validBaseConfig()
	cfg.VulnScan.Notifications.Enabled = true
	cfg.VulnScan.Notifications.UIBaseURL = "https://gate.example.com"
	cfg.Alerts.Email.Host = "smtp.example.com"
	cfg.Alerts.Email.From = "gate@example.com"
	return cfg
}

func TestValidate_VulnNotificationsComplete_NoError(t *testing.T) {
	// alerts.email stays disabled: notifications only borrow its SMTP settings.
	require.NoError(t, notificationsConfig().Validate())
}

func TestValidate_VulnNotificationsMissingSMTPHost_ReturnsError(t *testing.T) {
	cfg := notificationsConfig()
	cfg.Alerts.Email.Host = ""
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vuln_scan.notifications")
}

func TestValidate_VulnNotificationsMissingFrom_ReturnsError(t *testing.T) {
	cfg := notificationsConfig()
	cfg.Alerts.Email.From = ""
	require.Error(t, cfg.Validate())
}

func TestValidate_VulnNotificationsBadUIBaseURL_ReturnsError(t *testing.T) {
	for _, u := range []string{"", "gate.example.com", "ftp://gate.example.com", "https://"} {
		cfg := notificationsConfig()
		cfg.VulnScan.Notifications.UIBaseURL = u
		err := cfg.Validate()
		require.Error(t, err, "ui_base_url %q", u)
		assert.Contains(t, err.Error(), "ui_base_url")
	}
}

func TestValidate_VulnNotificationsDisabled_NoSMTPNeeded(t *testing.T) {
	cfg := validBaseConfig()
	cfg.VulnScan.Notifications.UIBaseURL = "garbage"
	require.NoError(t, cfg.Validate())
}
