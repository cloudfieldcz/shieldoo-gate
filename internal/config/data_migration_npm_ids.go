package config

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// npmArtifactRow is an artifacts row read by migration 048.
type npmArtifactRow struct {
	ID        string `db:"id"`
	Ecosystem string `db:"ecosystem"`
	Name      string `db:"name"`
}

// rows2scoped keeps the scoped npm rows (npm and npm__<index>).
func rows2scoped(rows []npmArtifactRow) []npmArtifactRow {
	var out []npmArtifactRow
	for _, r := range rows {
		if scanner.BaseEcosystem(scanner.Ecosystem(r.Ecosystem)) == scanner.EcosystemNPM && strings.HasPrefix(r.Name, "@") {
			out = append(out, r)
		}
	}
	return out
}

// legacyNPMArtifactName is the pre-#412 npm artifact-ID name encoding, which
// mapped @foo/bar and foo_bar to the same segment.
var legacyNPMArtifactName = strings.NewReplacer("/", "_", "@", "")

// migrateNPMScopedArtifactIDs (data migration 048, issue #412) rewrites the
// artifact ID of every scoped npm artifact (artifacts.name "@scope/name", in
// `npm` or an extra-index `npm__<index>` ecosystem) from the legacy segment
// "scope_name" to scanner.EncodeNPMArtifactName ("_<len>_scope_name").
//
// First, legacy policy_overrides named after the old segment are renamed to
// the scoped name or revoked (migrateNPMLegacyOverrides). Then, per artifact,
// in one transaction:
//   - a copy of the artifacts row is inserted under the new ID;
//   - scan_results, artifact_status, version_diff_results (both columns),
//     artifact_project_usage and sbom_metadata are repointed to it;
//   - audit_log is NOT rewritten (append-only invariant) — historical rows keep
//     the legacy ID;
//   - if the legacy status was QUARANTINED (hard or soft), the legacy ID is
//     kept with a copy of that status. A legacy ID may have been shared by the
//     scoped package and an unscoped look-alike, and the database cannot tell
//     which one caused the quarantine, so both IDs stay blocked (a hard
//     quarantine is never downgraded). The stub's name becomes the legacy
//     segment, since the unscoped look-alike is what requests it now; otherwise the legacy artifacts row is
//     deleted and an unscoped look-alike gets a fresh scan on its next fetch.
//
// Rows whose new ID already exists, or whose ID does not have the legacy
// shape, are left untouched and logged. Cache blobs are not moved: the first
// fetch under the new ID is a cache miss that re-downloads, re-verifies the
// recorded SHA-256 and rescans. Idempotent.
func migrateNPMScopedArtifactIDs(ctx context.Context, db *sqlx.DB) error {
	var rows []npmArtifactRow
	if err := db.SelectContext(ctx, &rows,
		`SELECT id, ecosystem, name FROM artifacts WHERE name LIKE '@%' ORDER BY id`); err != nil {
		return fmt.Errorf("listing scoped artifacts: %w", err)
	}

	if err := migrateNPMLegacyOverrides(ctx, db, rows2scoped(rows)); err != nil {
		return err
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
		keptLegacy, err := moveNPMArtifactID(ctx, db, r.ID, newID, parts[1])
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
func moveNPMArtifactID(ctx context.Context, db *sqlx.DB, oldID, newID, legacySegment string) (bool, error) {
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
		// The stub now stands for whatever requests the legacy ID — the
		// unscoped look-alike — so it carries the legacy segment as its name
		// instead of showing up as a second "@scope/name" artifact, and an
		// empty sha256: the scoped package's hash must not pin the look-alike
		// (false integrity quarantine on its first fetch) and must not
		// validate the scoped blob still cached under the legacy key (the npm
		// adapter treats a cached blob with an empty sha256 as an orphan).
		if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE artifacts SET name = ?, sha256 = '' WHERE id = ?`), legacySegment, oldID); err != nil {
			return false, fmt.Errorf("renaming legacy stub: %w", err)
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

// migrateNPMLegacyOverrides fixes policy_overrides written from a scoped npm
// artifact before #412. POST /artifacts/{id}/override took the name from the
// legacy ID segment, so an override meant for @foo/bar was stored as foo_bar.
// It never applied to @foo/bar, but with collision-free IDs it would apply to
// the unscoped package foo_bar — an attacker could publish foo_bar@<v> and
// ride the admin's ALLOW past a soft quarantine.
//
// For every active ALLOW override whose (ecosystem, name) equals the legacy segment
// of a scoped artifact in the same ecosystem:
//   - rename it to the scoped name (keeps the admin's intent) and write an
//     OVERRIDE_RENAMED audit row, unless
//   - the name is ambiguous (a genuine unscoped artifact with that name
//     exists, or two scoped names share the segment), or the rename would
//     collide with an existing active override on the scoped name: then the
//     row is revoked (never deleted) with an OVERRIDE_REVOKED audit row.
//
// Only ALLOW rows are considered: the buggy endpoint never wrote DENYs, so a
// DENY on foo_bar was typed by an admin for the unscoped package, and renaming
// or revoking it would loosen policy.
//
// Audit rows follow the migration convention (user_email "migration:048",
// plain INSERT, same transaction). Revoked rows are left as history. Runs
// before the artifact IDs are moved, against the pre-migration state.
func migrateNPMLegacyOverrides(ctx context.Context, db *sqlx.DB, scoped []npmArtifactRow) error {
	type key struct{ eco, seg string }
	targets := map[key]map[string]bool{}
	for _, r := range scoped {
		k := key{r.Ecosystem, legacyNPMArtifactName.Replace(r.Name)}
		if targets[k] == nil {
			targets[k] = map[string]bool{}
		}
		targets[k][r.Name] = true
	}
	if len(targets) == 0 {
		return nil
	}

	type override struct {
		ID        int64         `db:"id"`
		Ecosystem string        `db:"ecosystem"`
		Name      string        `db:"name"`
		Version   string        `db:"version"`
		Scope     string        `db:"scope"`
		Kind      string        `db:"kind"`
		ProjectID sql.NullInt64 `db:"project_id"`
	}

	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var all []override
	if err := tx.SelectContext(ctx, &all,
		`SELECT id, ecosystem, name, version, scope, kind, project_id
		   FROM policy_overrides WHERE revoked = FALSE AND kind = 'allow' ORDER BY id`); err != nil {
		return fmt.Errorf("listing policy_overrides: %w", err)
	}

	now := time.Now().UTC()
	auditSQL := tx.Rebind(`INSERT INTO audit_log (ts, event_type, artifact_id, reason, metadata_json, user_email, project_id)
		VALUES (?, ?, '', ?, ?, 'migration:048', ?)`)
	revokeSQL := tx.Rebind(`UPDATE policy_overrides SET revoked = TRUE, revoked_at = ?, reason = reason || ?
		WHERE id = ? AND revoked = FALSE`)
	renamed, revoked := 0, 0
	for _, o := range all {
		names := targets[key{o.Ecosystem, o.Name}]
		if len(names) == 0 {
			continue
		}
		var scopedName string
		for n := range names {
			scopedName = n
		}

		why := ""
		if len(names) > 1 {
			why = "legacy npm name is shared by several scoped packages"
		} else {
			var unscoped int
			if err := tx.GetContext(ctx, &unscoped,
				tx.Rebind(`SELECT COUNT(*) FROM artifacts WHERE ecosystem = ? AND name = ?`), o.Ecosystem, o.Name); err != nil {
				return fmt.Errorf("checking unscoped artifact %s: %w", o.Name, err)
			}
			if unscoped > 0 {
				why = "legacy npm name is also a real unscoped package"
			} else {
				var dup int
				if err := tx.GetContext(ctx, &dup, tx.Rebind(`SELECT COUNT(*) FROM policy_overrides
					WHERE revoked = FALSE AND ecosystem = ? AND name = ? AND version = ? AND scope = ?
					  AND kind = ? AND COALESCE(project_id, 0) = ?`),
					o.Ecosystem, scopedName, o.Version, o.Scope, o.Kind, o.ProjectID.Int64); err != nil {
					return fmt.Errorf("checking rename collision for override %d: %w", o.ID, err)
				}
				if dup > 0 {
					why = "an active override for " + scopedName + " already exists"
				}
			}
		}

		if why == "" {
			if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE policy_overrides SET name = ? WHERE id = ?`), scopedName, o.ID); err != nil {
				return fmt.Errorf("renaming override %d: %w", o.ID, err)
			}
			md, _ := json.Marshal(struct {
				OverrideID int64  `json:"override_id"`
				OldName    string `json:"old_name"`
				NewName    string `json:"new_name"`
				Migration  string `json:"migration"`
			}{o.ID, o.Name, scopedName, "048"})
			if _, err := tx.ExecContext(ctx, auditSQL, now, string(model.EventOverrideRenamed),
				fmt.Sprintf("override #%d renamed by migration 048: %s -> %s (legacy scoped npm artifact ID name)", o.ID, o.Name, scopedName),
				string(md), o.ProjectID); err != nil {
				return fmt.Errorf("auditing renamed override %d: %w", o.ID, err)
			}
			renamed++
			continue
		}

		suffix := fmt.Sprintf(" (revoked by migration 048: %s)", why)
		res, err := tx.ExecContext(ctx, revokeSQL, now, suffix, o.ID)
		if err != nil {
			return fmt.Errorf("revoking override %d: %w", o.ID, err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		md, _ := json.Marshal(struct {
			OverrideID int64  `json:"override_id"`
			Name       string `json:"name"`
			Reason     string `json:"reason"`
			Migration  string `json:"migration"`
		}{o.ID, o.Name, why, "048"})
		if _, err := tx.ExecContext(ctx, auditSQL, now, string(model.EventOverrideRevoked),
			fmt.Sprintf("override #%d revoked by migration 048: %s", o.ID, why),
			string(md), o.ProjectID); err != nil {
			return fmt.Errorf("auditing revoked override %d: %w", o.ID, err)
		}
		revoked++
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	log.Info().Int("renamed", renamed).Int("revoked", revoked).
		Msg("data migration 048: legacy scoped npm overrides fixed")
	return nil
}
