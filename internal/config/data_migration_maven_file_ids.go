package config

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

// mavenFilenameRe mirrors the Maven adapter's path component check.
var mavenFilenameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// mavenScannedExtensions mirrors the Maven adapter's scannableExtensions: only
// these files ever got an artifact row.
var mavenScannedExtensions = []string{".jar", ".war", ".aar", ".zip"}

// migrateMavenArtifactFileIDs carries legacy Maven artifact rows over to the
// per-file artifact ID (#411).
//
// Before #411 a Maven artifact ID was the GAV, <eco>:<group>:<artifact>:<version>,
// shared by every file of the version. The adapter now uses
// <eco>:<group>:<artifact>:<version>:<filename>. For every legacy row this
// migration inserts a copy of the artifact row and its artifact_status under
// the per-file ID of the file the row was created from (the basename of its
// upstream_url), so a quarantine, in particular a hard one, and the SHA-256
// pin used by the upstream integrity check keep applying to that file. When
// the upstream URL yields no usable filename, the main jar
// (<artifact>-<version>.jar) is assumed: failing closed on the main artifact
// beats dropping a hard quarantine.
//
// Nothing is deleted or rewritten: the legacy row keeps its scan results,
// SBOM, project usage and audit history (audit_log is append-only), and a
// per-file row that already exists is left untouched. Typosquat placeholder
// rows (<eco>:<group>:<artifact>:*) are name-level blocks and stay as they are.
func migrateMavenArtifactFileIDs(ctx context.Context, db *sqlx.DB) error {
	type legacyRow struct {
		ID          string `db:"id"`
		Ecosystem   string `db:"ecosystem"`
		Name        string `db:"name"`
		Version     string `db:"version"`
		UpstreamURL string `db:"upstream_url"`
	}
	var rows []legacyRow
	if err := db.SelectContext(ctx, &rows, db.Rebind(
		`SELECT id, ecosystem, name, version, upstream_url FROM artifacts WHERE ecosystem LIKE ?`), "maven%",
	); err != nil {
		return fmt.Errorf("listing maven artifacts: %w", err)
	}

	copied := 0
	for _, r := range rows {
		newID, ok := mavenPerFileID(r.ID, r.Ecosystem, r.Name, r.Version, r.UpstreamURL)
		if !ok {
			continue
		}
		var exists int
		err := db.GetContext(ctx, &exists, db.Rebind(`SELECT 1 FROM artifacts WHERE id = ?`), newID)
		if err == nil {
			continue
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("checking %s: %w", newID, err)
		}
		if err := copyMavenArtifact(ctx, db, r.ID, newID); err != nil {
			return fmt.Errorf("copy %s -> %s: %w", r.ID, newID, err)
		}
		copied++
	}
	log.Info().Int("copied", copied).Msg("maven per-file artifact ID migration done")
	return nil
}

// mavenPerFileID returns the per-file ID for a legacy Maven GAV row, or false
// when the row is not a legacy GAV row.
func mavenPerFileID(id, eco, name, version, upstreamURL string) (string, bool) {
	if !model.IsMavenEcosystem(eco) {
		return "", false
	}
	parts := strings.Split(id, ":")
	if len(parts) != 4 || parts[0] != eco || parts[3] == "*" || parts[3] != version ||
		parts[1]+":"+parts[2] != name || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", false
	}
	group, artifact := parts[1], parts[2]
	filename := ""
	if u, err := url.Parse(upstreamURL); err == nil && u.Path != "" {
		if base := path.Base(u.Path); mavenFilenameRe.MatchString(base) && hasScannedExtension(base) {
			filename = base
		}
	}
	if filename == "" {
		filename = artifact + "-" + version + ".jar"
		log.Warn().Str("artifact", id).Str("upstream_url", upstreamURL).
			Msg("maven per-file ID migration: no usable filename in upstream URL, assuming the main jar")
	}
	return model.MavenArtifactID(eco, group, artifact, version, filename), true
}

func hasScannedExtension(filename string) bool {
	for _, ext := range mavenScannedExtensions {
		if strings.HasSuffix(filename, ext) {
			return true
		}
	}
	return false
}

// copyMavenArtifact inserts copies of the artifact row and its status under
// newID in one transaction. last_scan_id is not copied: the scan results stay
// with the legacy row.
func copyMavenArtifact(ctx context.Context, db *sqlx.DB, oldID, newID string) error {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx, db.Rebind(`
		INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		SELECT ?, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path
		FROM artifacts WHERE id = ?`), newID, oldID); err != nil {
		return fmt.Errorf("insert artifact row: %w", err)
	}
	if _, err := tx.ExecContext(ctx, db.Rebind(`
		INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at, released_at, rescan_due_at)
		SELECT ?, status, quarantine_reason, quarantined_at, released_at, rescan_due_at
		FROM artifact_status WHERE artifact_id = ?`), newID, oldID); err != nil {
		return fmt.Errorf("insert artifact_status row: %w", err)
	}

	// A copy that inherits a quarantine gets a QUARANTINED audit row in the
	// same transaction, so the per-file artifact's history says where its
	// quarantine came from. audit_log is append-only (INSERT only, security
	// invariant 5); user_email "migration:047" marks the writer, and the plain
	// INSERT (not adapter.WriteAuditLog) raises no alert.
	var status string
	var reason sql.NullString
	if err := tx.QueryRowxContext(ctx, db.Rebind(
		`SELECT status, quarantine_reason FROM artifact_status WHERE artifact_id = ?`), newID,
	).Scan(&status, &reason); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("reading copied status: %w", err)
	}
	if status == string(model.StatusQuarantined) {
		if _, err := tx.ExecContext(ctx, db.Rebind(`INSERT INTO audit_log (ts, event_type, artifact_id, reason, metadata_json, user_email)
			VALUES (?, ?, ?, ?, ?, ?)`),
			time.Now().UTC(), string(model.EventQuarantined), newID,
			fmt.Sprintf("quarantine carried over from legacy Maven GAV artifact %s by migration %s: %s", oldID, mavenFileIDsMigration, reason.String),
			fmt.Sprintf(`{"legacy_artifact_id":%q,"migration":%q}`, oldID, mavenFileIDsMigration),
			"migration:"+mavenFileIDsMigration,
		); err != nil {
			return fmt.Errorf("auditing carried-over quarantine: %w", err)
		}
	}
	return tx.Commit()
}

// mavenFileIDsMigration is the number used in this migration's audit rows.
const mavenFileIDsMigration = "047"
