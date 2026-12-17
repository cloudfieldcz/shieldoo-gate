package config

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// dataMigration is a Go-level migration that runs after the SQL migrations
// in `migrations/{sqlite,postgres}/`. Used when the rewrite logic is more
// natural in Go than in SQL — e.g. when canonicalization rules already exist
// as a Go function and reimplementing them in cross-dialect SQL would be
// fragile.
type dataMigration struct {
	name string
	fn   func(context.Context, *sqlx.DB) error
}

// dataMigrations is the ordered list of Go-level data migrations.
//
// NEVER remove or rename an entry once it has shipped in any build.
// checkNoNewerDataMigrations refuses a database that holds a data_migrations
// name this binary does not know, so dropping or renaming a name would stop
// every database that already ran it from starting. To retire a migration,
// move its name to retiredDataMigrations instead.
var dataMigrations = []dataMigration{
	{name: "024_pypi_canonical_names", fn: migratePyPICanonicalNames},
	{name: "025_override_canonical_names", fn: migrateOverrideCanonicalNames},
	// Must stay after 025: it relies on 025 having merged legacy duplicates.
	{name: "045_override_unique_index_canonical_name", fn: migrateOverrideUniqueIndexCanonicalName},
	{name: "046_cve_ignore_expiry_utc", fn: migrateCVEIgnoreExpiryUTC},
	{name: "047_maven_artifact_file_ids", fn: migrateMavenArtifactFileIDs},
	{name: "048_npm_scoped_artifact_ids", fn: migrateNPMScopedArtifactIDs},
	// 049 must stay after 045: it rebuilds the same index (with the NuGet version expression).
	{name: "049_nuget_canonical_artifact_ids", fn: migrateNuGetCanonicalArtifactIDs},
	{name: "050_docker_internal_artifact_ids", fn: migrateDockerInternalArtifactIDs},
	// 051 must stay after 050: it shares its rewrite helpers and leaves the
	// internal ("_push_"/"_internal_") names to it.
	{name: "051_docker_upstream_artifact_ids", fn: migrateDockerUpstreamArtifactIDs},
}

// retiredDataMigrations lists data_migrations names that an earlier build
// wrote but this binary no longer runs (removed or renamed migrations).
// checkNoNewerDataMigrations accepts them. Names are never removed from this
// list either.
var retiredDataMigrations = []string{
	// Renamed to 046_cve_ignore_expiry_utc before release; only development
	// databases built from that commit hold it.
	"026_cve_ignore_expiry_utc",
}

// DockerManifestBackfillMigration is the data_migrations name of the Docker
// manifest metadata backfill. It runs outside runDataMigrations (it needs the
// cache, see internal/adapter/docker/manifest_backfill.go) but is still a
// name this binary writes, so checkNoNewerDataMigrations accepts it.
const DockerManifestBackfillMigration = "028_docker_manifest_meta_backfill"

// checkNoNewerDataMigrations refuses a database that a newer release has
// already migrated: a data_migrations row whose name this binary does not
// know. Data migrations rewrite artifact IDs (048, 049, 050, 051), so a binary
// that predates one looks rows up under the old ID scheme and can refuse
// clean artifacts (cache-integrity 403) or miss a quarantine stored under the
// new ID. Typical causes: a rollback without restoring the pre-upgrade
// database backup, or an old replica restarting during a rolling upgrade.
func checkNoNewerDataMigrations(db *sqlx.DB) error {
	known := map[string]bool{DockerManifestBackfillMigration: true}
	for _, m := range dataMigrations {
		known[m.name] = true
	}
	for _, name := range retiredDataMigrations {
		known[name] = true
	}
	var applied []string
	if err := db.Select(&applied, `SELECT name FROM data_migrations ORDER BY name`); err != nil {
		return fmt.Errorf("config: listing data_migrations: %w", err)
	}
	var unknown []string
	for _, name := range applied {
		if !known[name] {
			unknown = append(unknown, name)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("config: database was migrated by a newer release (data migrations %s unknown to this binary); "+
			"run the newer release, or restore the database backup taken before the upgrade (see docs/deployment.md#upgrading-to-this-release)",
			strings.Join(unknown, ", "))
	}
	return nil
}

// runDataMigrations applies any pending Go-level data migrations in slice
// order. They are tracked by name in the `data_migrations` table, independently
// of `schema_migrations`. A new data migration takes the next number after the
// latest SQL migration file at the time it is written (so the prefix tells
// roughly which schema it expects), but the number is only part of the name:
// execution order is the order of the dataMigrations slice.
func runDataMigrations(db *sqlx.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS data_migrations (
		name        TEXT PRIMARY KEY,
		applied_at  TIMESTAMP NOT NULL
	)`); err != nil {
		return fmt.Errorf("config: creating data_migrations: %w", err)
	}
	if err := checkNoNewerDataMigrations(db); err != nil {
		return err
	}
	for _, m := range dataMigrations {
		var count int
		_ = db.Get(&count, db.Rebind("SELECT COUNT(*) FROM data_migrations WHERE name = ?"), m.name)
		if count > 0 {
			continue
		}
		log.Info().Str("migration", m.name).Msg("applying data migration")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		err := m.fn(ctx, db)
		cancel()
		if err != nil {
			return fmt.Errorf("config: data migration %s: %w", m.name, err)
		}
		if _, err := db.Exec(db.Rebind("INSERT INTO data_migrations (name, applied_at) VALUES (?, ?)"), m.name, time.Now().UTC()); err != nil {
			return fmt.Errorf("config: marking data migration %s applied: %w", m.name, err)
		}
		log.Info().Str("migration", m.name).Msg("data migration applied")
	}
	return nil
}

// migratePyPICanonicalNames rewrites every PyPI artifact (and dependent rows)
// to use PEP 503 canonical names. See docs/plans/pypi-canonical-name-normalization.md
// for the full design rationale.
//
// Because FK constraints on dependent tables are not declared with ON UPDATE
// CASCADE, we cannot UPDATE artifacts.id in place. The rewrite is therefore
// done as INSERT-new + UPDATE-children + DELETE-old, all inside a single
// transaction so the database is never observed in an inconsistent state.
func migratePyPICanonicalNames(ctx context.Context, db *sqlx.DB) error {
	type pypiRow struct {
		ID      string `db:"id"`
		Name    string `db:"name"`
		Version string `db:"version"`
	}
	var rows []pypiRow
	if err := db.SelectContext(ctx, &rows,
		db.Rebind(`SELECT id, name, version FROM artifacts WHERE ecosystem = ?`),
		string(scanner.EcosystemPyPI),
	); err != nil {
		return fmt.Errorf("listing pypi artifacts: %w", err)
	}

	rewrites := 0
	for _, r := range rows {
		canon := scanner.CanonicalPackageName(scanner.EcosystemPyPI, r.Name)
		if canon == r.Name {
			continue
		}
		newID := rewriteArtifactID(r.ID, canon)
		if newID == "" {
			log.Warn().Str("artifact", r.ID).Msg("skipping pypi canonical-name migration: artifact ID has fewer than 3 segments")
			continue
		}
		if err := rewritePyPIArtifact(ctx, db, r.ID, newID, canon); err != nil {
			return fmt.Errorf("rewrite %s -> %s: %w", r.ID, newID, err)
		}
		rewrites++
	}
	log.Info().Int("rewrites", rewrites).Msg("pypi artifact canonical-name migration: artifacts done")

	// Side tables that key on (ecosystem, name) — not artifact_id — also need
	// the name canonicalized so future lookups by canonical name find them.
	// We use UPDATE ... WHERE name <> canonical(name), evaluating canonical()
	// in Go via a per-row UPDATE (cross-dialect, idempotent).
	if err := canonicalizePyPISideTable(ctx, db, "policy_overrides", []string{"id"}); err != nil {
		return err
	}
	if err := canonicalizePyPISideTable(ctx, db, "triage_cache", []string{"cache_key"}); err != nil {
		return err
	}
	if err := canonicalizePyPISideTable(ctx, db, "package_reputation", []string{"id"}); err != nil {
		return err
	}
	// popular_packages has PRIMARY KEY (ecosystem, name); collapsing two rows
	// into one is plausible if the popular-packages feed already reports both
	// spellings. We delete the non-canonical row in that case.
	if err := canonicalizePopularPackagesPyPI(ctx, db); err != nil {
		return err
	}
	return nil
}

// rewriteArtifactID replaces segment 2 (the package name) of an artifact ID
// with the canonical name, leaving the ecosystem, version, and filename
// segments untouched. Returns "" if the input ID has fewer than 3 segments.
func rewriteArtifactID(id, canonicalName string) string {
	parts := strings.SplitN(id, ":", 4)
	if len(parts) < 3 {
		return ""
	}
	parts[1] = canonicalName
	return strings.Join(parts, ":")
}

// rewritePyPIArtifact moves all references from oldID to newID atomically.
// Children are updated *before* the old artifact row is deleted; the new row
// is inserted *first* so child UPDATEs always have a valid FK target.
func rewritePyPIArtifact(ctx context.Context, db *sqlx.DB, oldID, newID, newName string) error {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// 1. Insert a copy of the artifact row under the new id+name.
	if _, err := tx.ExecContext(ctx, db.Rebind(`
		INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
		SELECT ?, ecosystem, ?, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path
		FROM artifacts WHERE id = ?`),
		newID, newName, oldID,
	); err != nil {
		return fmt.Errorf("insert new artifact row: %w", err)
	}

	// 2. Repoint every dependent table. Order is irrelevant — the new artifact
	//    row already exists, so each UPDATE's FK check sees a valid target.
	for _, q := range []string{
		`UPDATE scan_results            SET artifact_id      = ? WHERE artifact_id      = ?`,
		`UPDATE artifact_status         SET artifact_id      = ? WHERE artifact_id      = ?`,
		`UPDATE audit_log               SET artifact_id      = ? WHERE artifact_id      = ?`,
		`UPDATE version_diff_results    SET artifact_id      = ? WHERE artifact_id      = ?`,
		`UPDATE version_diff_results    SET previous_artifact = ? WHERE previous_artifact = ?`,
		`UPDATE artifact_project_usage  SET artifact_id      = ? WHERE artifact_id      = ?`,
		`UPDATE sbom_metadata           SET artifact_id      = ? WHERE artifact_id      = ?`,
	} {
		if _, err := tx.ExecContext(ctx, db.Rebind(q), newID, oldID); err != nil {
			return fmt.Errorf("repoint %q: %w", q, err)
		}
	}

	// 3. Delete the old artifact row. All ON DELETE CASCADE children were
	//    repointed in step 2, so this is a clean detach with no data loss.
	if _, err := tx.ExecContext(ctx, db.Rebind(`DELETE FROM artifacts WHERE id = ?`), oldID); err != nil {
		return fmt.Errorf("delete old artifact row: %w", err)
	}

	return tx.Commit()
}

// canonicalizePyPISideTable rewrites the `name` column of a side table for any
// PyPI rows whose name is not already canonical. Each row is updated in its
// own statement so we can compute canonical() in Go (cross-dialect). The
// `pkCols` argument names the primary-key columns used to address each row.
func canonicalizePyPISideTable(ctx context.Context, db *sqlx.DB, table string, pkCols []string) error {
	if len(pkCols) == 0 {
		return fmt.Errorf("canonicalizePyPISideTable: %s has no pk cols", table)
	}
	pkSelect := strings.Join(pkCols, ", ")
	q := fmt.Sprintf(`SELECT %s, name FROM %s WHERE ecosystem = ?`, pkSelect, table)
	rows, err := db.QueryxContext(ctx, db.Rebind(q), string(scanner.EcosystemPyPI))
	if err != nil {
		return fmt.Errorf("listing %s for pypi: %w", table, err)
	}
	type updateRec struct {
		pkVals  []any
		newName string
	}
	var updates []updateRec
	for rows.Next() {
		dest := make([]any, len(pkCols)+1)
		ptrs := make([]any, len(pkCols)+1)
		for i := range dest {
			ptrs[i] = &dest[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			rows.Close()
			return fmt.Errorf("scanning %s: %w", table, err)
		}
		nameStr, _ := dest[len(pkCols)].(string)
		canon := scanner.CanonicalPackageName(scanner.EcosystemPyPI, nameStr)
		if canon == nameStr {
			continue
		}
		updates = append(updates, updateRec{pkVals: dest[:len(pkCols)], newName: canon})
	}
	rows.Close()

	whereParts := make([]string, len(pkCols))
	for i, col := range pkCols {
		whereParts[i] = col + " = ?"
	}
	updateSQL := fmt.Sprintf(`UPDATE %s SET name = ? WHERE %s`, table, strings.Join(whereParts, " AND "))
	for _, u := range updates {
		args := append([]any{u.newName}, u.pkVals...)
		if _, err := db.ExecContext(ctx, db.Rebind(updateSQL), args...); err != nil {
			return fmt.Errorf("updating %s: %w", table, err)
		}
	}
	if len(updates) > 0 {
		log.Info().Str("table", table).Int("rewrites", len(updates)).Msg("pypi canonical-name migration: side table done")
	}
	return nil
}

// canonicalizePopularPackagesPyPI handles the popular_packages PRIMARY KEY
// (ecosystem, name) collision case: if both `strawberry-graphql` and
// `strawberry_graphql` rows exist, we keep the canonical row (or, if absent,
// rename the non-canonical one) and delete the duplicate.
func canonicalizePopularPackagesPyPI(ctx context.Context, db *sqlx.DB) error {
	type row struct {
		Name string `db:"name"`
	}
	var allRows []row
	if err := db.SelectContext(ctx, &allRows,
		db.Rebind(`SELECT name FROM popular_packages WHERE ecosystem = ?`),
		string(scanner.EcosystemPyPI),
	); err != nil {
		return fmt.Errorf("listing popular_packages pypi: %w", err)
	}
	existing := make(map[string]bool, len(allRows))
	for _, r := range allRows {
		existing[r.Name] = true
	}
	rewrites := 0
	for _, r := range allRows {
		canon := scanner.CanonicalPackageName(scanner.EcosystemPyPI, r.Name)
		if canon == r.Name {
			continue
		}
		if existing[canon] {
			// Canonical row already exists — drop the duplicate.
			if _, err := db.ExecContext(ctx,
				db.Rebind(`DELETE FROM popular_packages WHERE ecosystem = ? AND name = ?`),
				string(scanner.EcosystemPyPI), r.Name,
			); err != nil {
				return fmt.Errorf("deleting popular_packages duplicate: %w", err)
			}
		} else {
			// Rename non-canonical row in place.
			if _, err := db.ExecContext(ctx,
				db.Rebind(`UPDATE popular_packages SET name = ? WHERE ecosystem = ? AND name = ?`),
				canon, string(scanner.EcosystemPyPI), r.Name,
			); err != nil {
				return fmt.Errorf("renaming popular_packages row: %w", err)
			}
			existing[canon] = true
		}
		rewrites++
	}
	if rewrites > 0 {
		log.Info().Int("rewrites", rewrites).Msg("pypi canonical-name migration: popular_packages done")
	}
	return nil
}

// migrateOverrideCanonicalNames rewrites policy_overrides.name to the
// ecosystem's canonical form (scanner.CanonicalPackageName) for PyPI and
// NuGet — and, since 049 reuses it, the NuGet version to
// scanner.CanonicalVersion — including extra-index ecosystems (`pypi__<index>`,
// `nuget__<index>`). Before every override write path normalised the name,
// rows such as `PyYAML` or `Corp.Lib` were stored as typed and policy lookups
// (which compare the canonical name) never matched them.
//
// Renaming can make two active rows collide on idx_policy_overrides_unique_active
// (ecosystem, name, version, scope, project, kind). Per collision group one
// row is kept — no expiry beats an expiry, a later expiry beats an earlier
// one, then a row already in canonical form, then the lowest id — and the
// others are revoked (never deleted) with a reason suffix naming the kept
// row. ALLOW and DENY never collide (kind is part of the key). Runs in one
// transaction; idempotent.
func migrateOverrideCanonicalNames(ctx context.Context, db *sqlx.DB) error {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := canonicalizeOverrideNames(ctx, tx, "025"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// canonicalizeOverrideNames is the body of migrateOverrideCanonicalNames,
// run inside the caller's transaction (the caller commits). migration labels
// the revocation reason ("revoked by migration <label>") and the audit rows.
func canonicalizeOverrideNames(ctx context.Context, tx *sqlx.Tx, migration string) error {
	type row struct {
		ID        int64         `db:"id"`
		Ecosystem string        `db:"ecosystem"`
		Name      string        `db:"name"`
		Version   string        `db:"version"`
		Scope     string        `db:"scope"`
		ProjectID sql.NullInt64 `db:"project_id"`
		Kind      string        `db:"kind"`
		Revoked   bool          `db:"revoked"`
		ExpiresAt sql.NullTime  `db:"expires_at"`
	}

	var all []row
	if err := tx.SelectContext(ctx, &all,
		`SELECT id, ecosystem, name, version, scope, project_id, kind, revoked, expires_at
		   FROM policy_overrides ORDER BY id`); err != nil {
		return fmt.Errorf("listing policy_overrides: %w", err)
	}

	type groupKey struct {
		eco, name, version, scope, kind string
		project                         int64
	}
	var renames []row
	groups := map[groupKey][]row{}
	for _, r := range all {
		base := scanner.BaseEcosystem(scanner.Ecosystem(r.Ecosystem))
		if base != scanner.EcosystemPyPI && base != scanner.EcosystemNuGet {
			continue
		}
		canon := scanner.CanonicalPackageName(scanner.Ecosystem(r.Ecosystem), r.Name)
		canonVersion := scanner.CanonicalVersion(scanner.Ecosystem(r.Ecosystem), r.Version)
		if canon != r.Name || canonVersion != r.Version {
			renamed := r
			renamed.Name = canon
			renamed.Version = canonVersion
			renames = append(renames, renamed)
		}
		if r.Revoked {
			continue
		}
		k := groupKey{r.Ecosystem, canon, canonVersion, r.Scope, r.Kind, r.ProjectID.Int64}
		// Keep the original name on the grouped copy for the tie-break.
		groups[k] = append(groups[k], r)
	}

	// better reports whether a should be kept over b. canon and canonVersion
	// are the group's canonical name and version.
	better := func(a, b row, canon, canonVersion string) bool {
		switch {
		case !a.ExpiresAt.Valid && b.ExpiresAt.Valid:
			return true
		case a.ExpiresAt.Valid && !b.ExpiresAt.Valid:
			return false
		case a.ExpiresAt.Valid && !a.ExpiresAt.Time.Equal(b.ExpiresAt.Time):
			return a.ExpiresAt.Time.After(b.ExpiresAt.Time)
		}
		aCanon := a.Name == canon && a.Version == canonVersion
		bCanon := b.Name == canon && b.Version == canonVersion
		if aCanon != bCanon {
			return aCanon
		}
		return a.ID < b.ID
	}

	revokeSQL := tx.Rebind(`UPDATE policy_overrides
		SET revoked = TRUE, revoked_at = ?, reason = reason || ?
		WHERE id = ? AND revoked = FALSE`)
	// One OVERRIDE_REVOKED audit row per revoked override, in the same
	// transaction (audit_log is append-only: INSERT only, security invariant 5).
	// user_email is "migration:<n>". Written with a plain INSERT, not
	// adapter.WriteAuditLog, so it does not trigger alerts.
	auditSQL := tx.Rebind(`INSERT INTO audit_log (ts, event_type, artifact_id, reason, metadata_json, user_email, project_id)
		VALUES (?, 'OVERRIDE_REVOKED', '', ?, ?, ?, ?)`)
	now := time.Now().UTC()
	var revokedIDs []int64
	for k, rows := range groups {
		if len(rows) < 2 {
			continue
		}
		keep := rows[0]
		for _, r := range rows[1:] {
			if better(r, keep, k.name, k.version) {
				keep = r
			}
		}
		for _, r := range rows {
			if r.ID == keep.ID {
				continue
			}
			suffix := fmt.Sprintf(" (revoked by migration %s: duplicate of override #%d after package-name normalisation)", migration, keep.ID)
			res, err := tx.ExecContext(ctx, revokeSQL, now, suffix, r.ID)
			if err != nil {
				return fmt.Errorf("revoking duplicate override %d: %w", r.ID, err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, auditSQL, now,
				fmt.Sprintf("override #%d revoked by migration %s: duplicate of override #%d after package-name normalisation", r.ID, migration, keep.ID),
				fmt.Sprintf(`{"override_id":%d,"kept_override_id":%d,"migration":%q}`, r.ID, keep.ID, migration),
				"migration:"+migration, r.ProjectID,
			); err != nil {
				return fmt.Errorf("auditing revoked override %d: %w", r.ID, err)
			}
			revokedIDs = append(revokedIDs, r.ID)
		}
	}

	renameSQL := tx.Rebind(`UPDATE policy_overrides SET name = ?, version = ? WHERE id = ?`)
	for _, r := range renames {
		if _, err := tx.ExecContext(ctx, renameSQL, r.Name, r.Version, r.ID); err != nil {
			return fmt.Errorf("renaming override %d: %w", r.ID, err)
		}
	}
	renamedIDs := make([]int64, len(renames))
	for i, r := range renames {
		renamedIDs[i] = r.ID
	}
	log.Info().Str("migration", migration).
		Int("renamed", len(renames)).Ints64("renamed_ids", renamedIDs).
		Int("revoked_duplicates", len(revokedIDs)).Ints64("revoked_ids", revokedIDs).
		Msg("policy override canonical-name migration staged (committed by the caller)")
	return nil
}

// overrideIndexNameExpr / overrideIndexVersionExpr are the name and version
// key expressions of idx_policy_overrides_unique_active. NuGet (`nuget` and
// `nuget__<index>`) ids and versions are case-insensitive, so they compare
// LOWER(...), matching policy.OverrideNameColumn / OverrideVersionColumn: a
// legacy `Contoso.Lib` / `2.0.0-RC1` and a new `contoso.lib` / `2.0.0-rc1`
// cannot both be active. PyPI names are canonicalised on every write path
// (PEP 503 is not expressible in portable SQL), all other ecosystems are
// case-sensitive. revokeOverrideIndexCollisions groups by the very same
// expressions, so the index build cannot fail on a pair the Go canonical form
// keeps apart (PostgreSQL LOWER also folds non-ASCII letters, Go asciiLower
// does not).
const (
	overrideIndexNameExpr    = `(CASE WHEN ecosystem = 'nuget' OR SUBSTR(ecosystem, 1, 7) = 'nuget__' THEN LOWER(name) ELSE name END)`
	overrideIndexVersionExpr = `(CASE WHEN ecosystem = 'nuget' OR SUBSTR(ecosystem, 1, 7) = 'nuget__' THEN LOWER(version) ELSE version END)`
)

// overrideUniqueActiveIndexSQL is the canonical definition of the partial
// unique index on active overrides (migration 026 created an older, case-exact
// form; docs/data-model.md quotes this one). Valid in SQLite (3.23+) and
// PostgreSQL alike.
const overrideUniqueActiveIndexSQL = `CREATE UNIQUE INDEX IF NOT EXISTS idx_policy_overrides_unique_active
	ON policy_overrides (
		ecosystem,
		` + overrideIndexNameExpr + `,
		` + overrideIndexVersionExpr + `,
		scope, COALESCE(project_id, 0), kind)
	WHERE revoked = FALSE`

// migrateOverrideUniqueIndexCanonicalName replaces the case-exact
// idx_policy_overrides_unique_active with overrideUniqueActiveIndexSQL. It is
// a Go data migration, not an SQL file, because it must run after 025 has
// renamed and de-duplicated legacy names (SQL migrations run before data
// migrations; building the index first would fail on a legacy `Foo` + `foo`
// pair). See rebuildOverrideUniqueIndex. Canonicalisation and the index
// rebuild share one transaction: a replica that dies in between leaves
// nothing half-done for the next rollout step.
func migrateOverrideUniqueIndexCanonicalName(ctx context.Context, db *sqlx.DB) error {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := rebuildOverrideUniqueIndex(ctx, tx, "045"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// rebuildOverrideUniqueIndex drops idx_policy_overrides_unique_active,
// re-runs the idempotent name / version canonicalisation (catches rows
// written since the last run), revokes every remaining group of active rows
// that collides on the index key expressions, and creates the index. Runs in
// the caller's transaction; migration labels revocations and audit rows.
func rebuildOverrideUniqueIndex(ctx context.Context, tx *sqlx.Tx, migration string) error {
	if _, err := tx.ExecContext(ctx, `DROP INDEX IF EXISTS idx_policy_overrides_unique_active`); err != nil {
		return fmt.Errorf("dropping unique index: %w", err)
	}
	if err := canonicalizeOverrideNames(ctx, tx, migration); err != nil {
		return err
	}
	if err := revokeOverrideIndexCollisions(ctx, tx, migration); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, overrideUniqueActiveIndexSQL); err != nil {
		return fmt.Errorf("creating unique index: %w", err)
	}
	return nil
}

// revokeOverrideIndexCollisions finds groups of active overrides that share
// the unique index key — computed with the index's own SQL expressions, so
// the database's LOWER decides, not Go — and revokes all but one per group
// (same keep rule as canonicalizeOverrideNames: no expiry, later expiry,
// lowest id), writing one OVERRIDE_REVOKED audit row per revocation. After
// canonicalizeOverrideNames this only finds pairs that the database folds
// but Go does not: non-ASCII NuGet names / versions on PostgreSQL.
func revokeOverrideIndexCollisions(ctx context.Context, tx *sqlx.Tx, migration string) error {
	type key struct {
		Ecosystem string `db:"ecosystem"`
		Name      string `db:"k_name"`
		Version   string `db:"k_version"`
		Scope     string `db:"scope"`
		Project   int64  `db:"k_project"`
		Kind      string `db:"kind"`
	}
	var keys []key
	if err := tx.SelectContext(ctx, &keys, `SELECT ecosystem, `+overrideIndexNameExpr+` AS k_name, `+overrideIndexVersionExpr+` AS k_version,
			scope, COALESCE(project_id, 0) AS k_project, kind
		  FROM policy_overrides WHERE revoked = FALSE
		 GROUP BY ecosystem, `+overrideIndexNameExpr+`, `+overrideIndexVersionExpr+`, scope, COALESCE(project_id, 0), kind
		HAVING COUNT(*) > 1`); err != nil {
		return fmt.Errorf("finding unique index collisions: %w", err)
	}
	type row struct {
		ID        int64         `db:"id"`
		ProjectID sql.NullInt64 `db:"project_id"`
		ExpiresAt sql.NullTime  `db:"expires_at"`
	}
	revokeSQL := tx.Rebind(`UPDATE policy_overrides
		SET revoked = TRUE, revoked_at = ?, reason = reason || ?
		WHERE id = ? AND revoked = FALSE`)
	auditSQL := tx.Rebind(`INSERT INTO audit_log (ts, event_type, artifact_id, reason, metadata_json, user_email, project_id)
		VALUES (?, 'OVERRIDE_REVOKED', '', ?, ?, ?, ?)`)
	now := time.Now().UTC()
	var revokedIDs []int64
	for _, k := range keys {
		var rows []row
		if err := tx.SelectContext(ctx, &rows, tx.Rebind(`SELECT id, project_id, expires_at FROM policy_overrides
			WHERE revoked = FALSE AND ecosystem = ? AND `+overrideIndexNameExpr+` = ? AND `+overrideIndexVersionExpr+` = ?
			  AND scope = ? AND COALESCE(project_id, 0) = ? AND kind = ?
			ORDER BY id`), k.Ecosystem, k.Name, k.Version, k.Scope, k.Project, k.Kind); err != nil {
			return fmt.Errorf("listing colliding overrides: %w", err)
		}
		if len(rows) < 2 {
			continue
		}
		keep := rows[0]
		for _, r := range rows[1:] {
			switch {
			case !r.ExpiresAt.Valid && keep.ExpiresAt.Valid:
				keep = r
			case r.ExpiresAt.Valid && keep.ExpiresAt.Valid && r.ExpiresAt.Time.After(keep.ExpiresAt.Time):
				keep = r
			}
		}
		for _, r := range rows {
			if r.ID == keep.ID {
				continue
			}
			suffix := fmt.Sprintf(" (revoked by migration %s: duplicate of override #%d on the unique index key)", migration, keep.ID)
			res, err := tx.ExecContext(ctx, revokeSQL, now, suffix, r.ID)
			if err != nil {
				return fmt.Errorf("revoking colliding override %d: %w", r.ID, err)
			}
			if n, _ := res.RowsAffected(); n == 0 {
				continue
			}
			if _, err := tx.ExecContext(ctx, auditSQL, now,
				fmt.Sprintf("override #%d revoked by migration %s: duplicate of override #%d on the unique index key", r.ID, migration, keep.ID),
				fmt.Sprintf(`{"override_id":%d,"kept_override_id":%d,"migration":%q}`, r.ID, keep.ID, migration),
				"migration:"+migration, r.ProjectID,
			); err != nil {
				return fmt.Errorf("auditing revoked override %d: %w", r.ID, err)
			}
			revokedIDs = append(revokedIDs, r.ID)
		}
	}
	if len(revokedIDs) > 0 {
		log.Warn().Str("migration", migration).Ints64("revoked_ids", revokedIDs).
			Msg("policy overrides revoked: duplicates on the unique index key (database case folding)")
	}
	return nil
}

// migrateCVEIgnoreExpiryUTC rewrites cve_ignores.expires_at to UTC on SQLite.
// Before issue #394 the API stored the client's RFC3339 offset verbatim
// ("... +14:00"), and SQLite compares the TEXT column lexically against a UTC
// "now", so such an ignore stayed active for up to 14 h past its real expiry
// (or expired early with a negative offset). The instant is preserved; only
// the representation changes. PostgreSQL stores TIMESTAMPTZ and compares
// instants, so this is a no-op there. Idempotent.
func migrateCVEIgnoreExpiryUTC(ctx context.Context, db *sqlx.DB) error {
	if db.DriverName() == "postgres" {
		return nil
	}
	type row struct {
		ID        int64        `db:"id"`
		ExpiresAt sql.NullTime `db:"expires_at"`
	}
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var rows []row
	if err := tx.SelectContext(ctx, &rows,
		`SELECT id, expires_at FROM cve_ignores WHERE expires_at IS NOT NULL`); err != nil {
		return fmt.Errorf("listing cve_ignores: %w", err)
	}
	for _, r := range rows {
		if !r.ExpiresAt.Valid {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE cve_ignores SET expires_at = ? WHERE id = ?`,
			r.ExpiresAt.Time.UTC(), r.ID); err != nil {
			return fmt.Errorf("rewriting cve_ignores %d expires_at: %w", r.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	if len(rows) > 0 {
		log.Info().Int("rows", len(rows)).Msg("data migration 046: cve_ignores.expires_at normalised to UTC")
	}
	return nil
}
