package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validAuthConfig() *Config {
	c := &Config{}
	c.Auth.Enabled = true
	c.Auth.IssuerURL = "https://idp.example.com"
	c.Auth.ClientID = "shieldoo-gate"
	c.Auth.RedirectURL = "https://gate.example.com/auth/callback"
	return c
}

func TestValidateAuth_SessionDurationsValid_OK(t *testing.T) {
	c := validAuthConfig()
	c.Auth.SessionTTL = "30m"
	c.Auth.SessionMaxLifetime = "12h"
	require.NoError(t, c.validateAuth())
}

func TestValidateAuth_BadSessionMaxLifetime_Rejected(t *testing.T) {
	c := validAuthConfig()
	c.Auth.SessionMaxLifetime = "forever"
	err := c.validateAuth()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.session_max_lifetime")
}

func TestValidateAuth_NonPositiveSessionMaxLifetime_Rejected(t *testing.T) {
	c := validAuthConfig()
	c.Auth.SessionMaxLifetime = "0s"
	err := c.validateAuth()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.session_max_lifetime")
}

func TestValidateAuth_MaxLifetimeBelowTTL_Rejected(t *testing.T) {
	c := validAuthConfig()
	c.Auth.SessionTTL = "1h"
	c.Auth.SessionMaxLifetime = "30m"
	err := c.validateAuth()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "auth.session_max_lifetime")
}
