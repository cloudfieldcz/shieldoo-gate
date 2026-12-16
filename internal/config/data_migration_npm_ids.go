package config

import (
	"context"
	"fmt"
	"strings"

	"github.com/jmoiron/sqlx"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// legacyNPMArtifactName is the pre-#412 npm artifact-ID name encoding, which
// mapped @foo/bar and foo_bar to the same segment.
var legacyNPMArtifactName = strings.NewReplacer("/", "_", "@", "")

// migrateNPMScopedArtifactIDs (data migration 048, issue #412) rewrites the
// artifact ID of every scoped npm artifact (artifacts.name "@scope/name", in
// `npm` or an extra-index `npm__<index>` ecosystem) from the legacy segment
// "scope_name" to scanner.EncodeNPMArtifactName ("_<len>_scope_name").
//
// Per artifact, in one transaction:
//   - a copy of the artifacts row is inserted under the new ID;
//   - scan_results, artifact_status, version_diff_results (both columns),
//     artifact_project_usage and sbom_metadata are repointed to it;
//   - audit_log is NOT rewritten (append-only invariant) — historical rows keep
//     the legacy ID;
//   - if the legacy status was QUARANTINED (hard or soft), the legacy ID is
//     kept with a copy of that status. A legacy ID may have been shared by the
//     scoped package and an unscoped look-alike, and the database cannot tell
//     which one caused the quarantine, so both IDs stay blocked (a hard
//     quarantine is never downgraded); otherwise the legacy artifacts row is
//     deleted and an unscoped look-alike gets a fresh scan on its next fetch.
//
// Rows whose new ID already exists, or whose ID does not have the legacy
// shape, are left untouched and logged. Cache blobs are not moved: the first
// fetch under the new ID is a cache miss that re-downloads, re-verifies the
// recorded SHA-256 and rescans. Idempotent.
func migrateNPMScopedArtifactIDs(ctx context.Context, db *sqlx.DB) error {
	type row struct {
		ID        string `db:"id"`
		Ecosystem string `db:"ecosystem"`
		Name      string `db:"name"`
	}
	var rows []row
	if err := db.SelectContext(ctx, &rows,
		`SELECT id, ecosystem, name FROM artifacts WHERE name LIKE '@%' ORDER BY id`); err != nil {
		return fmt.Errorf("listing scoped artifacts: %w", err)
	}

	moved, kept := 0, 0
	for _, r := range rows {
		if scanner.BaseEcosystem(scanner.Ecosystem(r.Ecosystem)) != scanner.EcosystemNPM {
			continue
		}
		enc, err := scanner.EncodeNPMArtifactName(r.Name)
		if err != nil {
			log.Warn().Err(err).Str("artifact", r.ID).Msg("data migration 048: skipping unencodable npm name")
			continue
		}
		parts := strings.SplitN(r.ID, ":", 4)
		if len(parts) != 3 || parts[1] == enc {
			continue // not an npm tarball ID, or already migrated
		}
		if parts[1] != legacyNPMArtifactName.Replace(r.Name) {
			log.Warn().Str("artifact", r.ID).Str("name", r.Name).Msg("data migration 048: skipping npm ID with unexpected shape")
			continue
		}
		newID := parts[0] + ":" + enc + ":" + parts[2]
		keptLegacy, err := moveNPMArtifactID(ctx, db, r.ID, newID)
		if err != nil {
			return fmt.Errorf("rewrite %s -> %s: %w", r.ID, newID, err)
		}
		if keptLegacy {
			kept++
		}
		moved++
	}
	log.Info().Int("rewritten", moved).Int("legacy_quarantine_kept", kept).
		Msg("data migration 048: npm scoped artifact IDs rewritten")
	return nil
}

// moveNPMArtifactID moves oldID's rows to newID (see migrateNPMScopedArtifactIDs)
// and reports whether the legacy ID was kept as a quarantine stub. A newID
// that already exists leaves everything untouched.
func moveNPMArtifactID(ctx context.Context, db *sqlx.DB, oldID, newID string) (bool, error) {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck

	var exists int
	if err := tx.GetContext(ctx, &exists, tx.Rebind(`SELECT COUNT(*) FROM artifacts WHERE id = ?`), newID); err != nil {
		return false, fmt.Errorf("checking new id: %w", err)
	}
	if exists > 0 {
		log.Warn().Str("artifact", oldID).Str("new_id", newID).
			Msg("data migration 048: new npm ID already exists, legacy row left untouched")
		return false, nil
	}

	var quarantined int
	if err := tx.GetContext(ctx, &quarantined,
		tx.Rebind(`SELECT COUNT(*) FROM artifact_status WHERE artifact_id = ? AND status = ?`),
		oldID, string(model.StatusQuarantined)); err != nil {
		return false, fmt.Errorf("reading legacy status: %w", err)
	}

	if err := copyRowWithNewKey(ctx, tx, "artifacts", "id", oldID, newID, nil); err != nil {
		return false, err
	}
	for _, q := range []string{
		`UPDATE scan_results           SET artifact_id       = ? WHERE artifact_id       = ?`,
		`UPDATE artifact_status        SET artifact_id       = ? WHERE artifact_id       = ?`,
		`UPDATE version_diff_results   SET artifact_id       = ? WHERE artifact_id       = ?`,
		`UPDATE version_diff_results   SET previous_artifact = ? WHERE previous_artifact = ?`,
		`UPDATE artifact_project_usage SET artifact_id       = ? WHERE artifact_id       = ?`,
		`UPDATE sbom_metadata          SET artifact_id       = ? WHERE artifact_id       = ?`,
	} {
		if _, err := tx.ExecContext(ctx, tx.Rebind(q), newID, oldID); err != nil {
			return false, fmt.Errorf("repoint %q: %w", q, err)
		}
	}

	if quarantined > 0 {
		// Keep the legacy ID blocked: copy the (moved) status back without the
		// scan link — the scan history now belongs to the scoped ID.
		if err := copyRowWithNewKey(ctx, tx, "artifact_status", "artifact_id", newID, oldID,
			map[string]string{"last_scan_id": "NULL"}); err != nil {
			return false, err
		}
	} else if _, err := tx.ExecContext(ctx, tx.Rebind(`DELETE FROM artifacts WHERE id = ?`), oldID); err != nil {
		return false, fmt.Errorf("delete legacy artifact row: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return quarantined > 0, nil
}

// copyRowWithNewKey inserts a copy of table's row keyCol = fromKey under toKey,
// carrying every column the table has today (so columns added by later
// migrations are not silently dropped). overrides replaces the value
// expression of named columns (e.g. "NULL").
func copyRowWithNewKey(ctx context.Context, tx *sqlx.Tx, table, keyCol, fromKey, toKey string, overrides map[string]string) error {
	rows, err := tx.QueryxContext(ctx, fmt.Sprintf(`SELECT * FROM %s WHERE 1 = 0`, table))
	if err != nil {
		return fmt.Errorf("reading %s columns: %w", table, err)
	}
	cols, err := rows.Columns()
	rows.Close()
	if err != nil {
		return fmt.Errorf("reading %s columns: %w", table, err)
	}
	exprs := make([]string, len(cols))
	for i, c := range cols {
		switch {
		case c == keyCol:
			exprs[i] = "?"
		case overrides[c] != "":
			exprs[i] = overrides[c]
		default:
			exprs[i] = c
		}
	}
	q := fmt.Sprintf(`INSERT INTO %s (%s) SELECT %s FROM %s WHERE %s = ?`,
		table, strings.Join(cols, ", "), strings.Join(exprs, ", "), table, keyCol)
	if _, err := tx.ExecContext(ctx, tx.Rebind(q), toKey, fromKey); err != nil {
		return fmt.Errorf("copying %s row: %w", table, err)
	}
	return nil
}
