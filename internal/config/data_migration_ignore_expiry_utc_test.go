package config

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrateCVEIgnoreExpiryUTC_OffsetValues_RewrittenToUTC(t *testing.T) {
	db, err := InitDB(SQLiteMemoryConfig())
	require.NoError(t, err)
	defer db.Close()

	_, err = db.Exec(`INSERT INTO components (project_id, name, ecosystem, enabled) VALUES (1, 'api', 'pypi', 1)`)
	require.NoError(t, err)
	plus14 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.FixedZone("+14", 14*3600))
	minus5 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.FixedZone("-05", -5*3600))
	for i, exp := range []any{plus14, minus5, nil} {
		_, err = db.Exec(`INSERT INTO cve_ignores (component_id, cve_id, package_name, reason, created_by_email, expires_at)
		                  VALUES (1, ?, 'urllib3', 'r', 'ops@example.com', ?)`, []string{"CVE-1", "CVE-2", "CVE-3"}[i], exp)
		require.NoError(t, err)
	}

	require.NoError(t, migrateCVEIgnoreExpiryUTC(context.Background(), db.DB))
	require.NoError(t, migrateCVEIgnoreExpiryUTC(context.Background(), db.DB), "idempotent")

	type row struct {
		CVE string  `db:"cve_id"`
		Raw *string `db:"raw"`
	}
	var rows []row
	require.NoError(t, db.Select(&rows, `SELECT cve_id, CAST(expires_at AS TEXT) AS raw FROM cve_ignores ORDER BY cve_id`))
	require.Len(t, rows, 3)
	assert.Equal(t, "2027-01-01 20:00:00+00:00", *rows[0].Raw)
	assert.Equal(t, "2027-01-02 15:00:00+00:00", *rows[1].Raw)
	assert.Nil(t, rows[2].Raw)
}
