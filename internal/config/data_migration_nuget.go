package config

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner"
)

// nugetEcosystemSQL matches the bare and the namespaced NuGet ecosystems
// (`nuget`, `nuget__<index>`) — same expression as overrideUniqueActiveIndexSQL.
const nugetEcosystemSQL = `(ecosystem = 'nuget' OR SUBSTR(ecosystem, 1, 7) = 'nuget__')`

// migrateNuGetCanonicalArtifactIDs is data migration 049 (issue #406). Before
// it, the NuGet adapter keyed artifacts on the request spelling, so
// `nuget:Foo:1.0.0-RC1` and `nuget:foo:1.0.0-rc1` were two artifacts with two
// verdicts — a manual or threat-feed quarantine on one spelling did not block
// the other. The adapter now canonicalises id and version
// (scanner.CanonicalArtifactID); this migration rewrites the rows written
// before:
//
//   - every NuGet artifact (also `nuget__<index>`) moves to its canonical ID,
//     name and version; rows that collapse onto one canonical ID are merged
//     (mergeNuGetArtifactGroup: the most restrictive status wins, children
//     are repointed and de-duplicated);
//   - tag_digest_history rows of NuGet packages get the canonical name and
//     version (duplicates dropped);
//   - policy_overrides get canonical NuGet names and versions (colliding
//     active rows revoked with an audit row), and the unique-active index is
//     rebuilt with its case-insensitive NuGet version expression.
//
// audit_log is never rewritten (append-only, security invariant 5): every
// legacy artifact ID that disappears gets one ARTIFACT_DELETED audit row
// (user_email "migration:049") naming its canonical ID, so its history stays
// traceable. Cache objects stored under a legacy ID are left as orphans; a
// cache hit always runs VerifyCacheIntegrity against the canonical row's
// sha256 before serving, and a miss re-downloads and re-scans. All in one
// transaction; idempotent.
func migrateNuGetCanonicalArtifactIDs(ctx context.Context, db *sqlx.DB) error {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	merged, err := canonicalizeNuGetArtifacts(ctx, tx)
	if err != nil {
		return err
	}
	if err := canonicalizeNuGetTagDigestHistory(ctx, tx); err != nil {
		return err
	}
	if err := rebuildOverrideUniqueIndex(ctx, tx, "049"); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	log.Info().Int("legacy_ids_rewritten", merged).Msg("data migration 049: NuGet artifact IDs canonicalised")
	return nil
}

type nugetArtifactRow struct {
	ID        string    `db:"id"`
	Ecosystem string    `db:"ecosystem"`
	Name      string    `db:"name"`
	Version   string    `db:"version"`
	CachedAt  time.Time `db:"cached_at"`
}

type nugetStatusRow struct {
	ArtifactID string         `db:"artifact_id"`
	Status     string         `db:"status"`
	Reason     sql.NullString `db:"quarantine_reason"`
}

// canonicalizeNuGetArtifacts groups NuGet artifacts by canonical ID and
// merges every group that is not already a single canonical row. Returns the
// number of legacy IDs removed.
func canonicalizeNuGetArtifacts(ctx context.Context, tx *sqlx.Tx) (int, error) {
	var rows []nugetArtifactRow
	if err := tx.SelectContext(ctx, &rows,
		`SELECT id, ecosystem, name, version, cached_at FROM artifacts WHERE `+nugetEcosystemSQL+` ORDER BY id`); err != nil {
		return 0, fmt.Errorf("listing nuget artifacts: %w", err)
	}
	groups := map[string][]nugetArtifactRow{}
	var keys []string
	for _, r := range rows {
		canon := scanner.CanonicalArtifactID(scanner.Ecosystem(r.Ecosystem), r.Name, r.Version)
		if _, ok := groups[canon]; !ok {
			keys = append(keys, canon)
		}
		groups[canon] = append(groups[canon], r)
	}
	sort.Strings(keys)
	removed := 0
	for _, canon := range keys {
		g := groups[canon]
		if len(g) == 1 && g[0].ID == canon &&
			g[0].Name == scanner.CanonicalPackageName(scanner.Ecosystem(g[0].Ecosystem), g[0].Name) &&
			g[0].Version == scanner.CanonicalVersion(scanner.Ecosystem(g[0].Ecosystem), g[0].Version) {
			continue
		}
		n, err := mergeNuGetArtifactGroup(ctx, tx, canon, g)
		if err != nil {
			return removed, fmt.Errorf("canonicalising %s: %w", canon, err)
		}
		removed += n
	}
	return removed, nil
}

// statusRestrictiveness ranks an artifact_status row; the highest rank wins
// when legacy rows merge. A hard quarantine is never downgraded: it outranks
// everything (also a PENDING_SCAN rescan that still carries a hard reason),
// then a soft quarantine, then a blocking PENDING_SCAN (scanner outage /
// rescan of a soft quarantine), SUSPICIOUS, a non-blocking PENDING_SCAN
// and CLEAN. An unknown status ranks above CLEAN.
func statusRestrictiveness(s nugetStatusRow) int {
	reason := s.Reason.String
	switch model.Status(s.Status) {
	case model.StatusQuarantined:
		if model.IsHardQuarantine(reason) {
			return 6
		}
		return 5
	case model.StatusPendingScan:
		// A rescan of a hard quarantine keeps its hard reason; QuarantineBlocks
		// refuses it for every project, exactly like a hard quarantine.
		if reason != "" && reason != model.ScanUnavailableReason && model.IsHardQuarantine(reason) {
			return 6
		}
		if reason != "" {
			return 4
		}
		return 2
	case model.StatusSuspicious:
		return 3
	case model.StatusClean:
		return 0
	default:
		return 1
	}
}

// mergeNuGetArtifactGroup moves the legacy rows of one canonical ID onto it.
//
//   - artifacts: the row already stored under the canonical ID survives;
//     without one, a copy of the most recently cached legacy row is inserted
//     under the canonical ID / name / version. Its sha256 is what every later
//     cache hit is verified against.
//   - artifact_status: the most restrictive row of the group survives
//     (statusRestrictiveness; tie → the canonical row, then the artifact
//     survivor, then the lowest ID) and is moved to the canonical ID.
//   - scan_results are repointed; version_diff_results are repointed with
//     duplicates on uq_version_diff_pair dropped; artifact_project_usage rows
//     of the same project are merged (earliest first use, latest last use,
//     summed count); sbom_metadata keeps one row (canonical, artifact
//     survivor, then lowest ID).
//   - every legacy artifacts row is deleted and gets an ARTIFACT_DELETED audit
//     row.
func mergeNuGetArtifactGroup(ctx context.Context, tx *sqlx.Tx, canon string, g []nugetArtifactRow) (int, error) {
	eco := scanner.Ecosystem(g[0].Ecosystem)
	canonName := scanner.CanonicalPackageName(eco, g[0].Name)
	canonVersion := scanner.CanonicalVersion(eco, g[0].Version)

	// 1. Artifact survivor.
	survivor := ""
	for _, r := range g {
		if r.ID == canon {
			survivor = canon
		}
	}
	if survivor == "" {
		best := g[0]
		for _, r := range g[1:] {
			if r.CachedAt.After(best.CachedAt) {
				best = r
			}
		}
		survivor = best.ID
		if _, err := tx.ExecContext(ctx, tx.Rebind(`
			INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			SELECT ?, ecosystem, ?, ?, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path
			FROM artifacts WHERE id = ?`), canon, canonName, canonVersion, survivor); err != nil {
			return 0, fmt.Errorf("inserting canonical artifact row: %w", err)
		}
	} else if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE artifacts SET name = ?, version = ? WHERE id = ?`),
		canonName, canonVersion, canon); err != nil {
		return 0, fmt.Errorf("normalising canonical artifact row: %w", err)
	}

	var legacy []string
	for _, r := range g {
		if r.ID != canon {
			legacy = append(legacy, r.ID)
		}
	}
	members := make([]string, 0, len(g))
	for _, r := range g {
		members = append(members, r.ID)
	}
	q, args, err := sqlx.In(`SELECT artifact_id, status, quarantine_reason FROM artifact_status WHERE artifact_id IN (?)`, members)
	if err != nil {
		return 0, err
	}
	var statuses []nugetStatusRow
	if err := tx.SelectContext(ctx, &statuses, tx.Rebind(q), args...); err != nil {
		return 0, fmt.Errorf("listing statuses: %w", err)
	}

	// 2. Status survivor: most restrictive.
	keptStatus := ""
	if len(statuses) > 0 {
		tieRank := func(id string) int {
			switch id {
			case canon:
				return 0
			case survivor:
				return 1
			}
			return 2
		}
		best := statuses[0]
		for _, s := range statuses[1:] {
			rs, rb := statusRestrictiveness(s), statusRestrictiveness(best)
			if rs > rb || (rs == rb && (tieRank(s.ArtifactID) < tieRank(best.ArtifactID) ||
				(tieRank(s.ArtifactID) == tieRank(best.ArtifactID) && s.ArtifactID < best.ArtifactID))) {
				best = s
			}
		}
		keptStatus = best.ArtifactID
		for _, s := range statuses {
			if s.ArtifactID == keptStatus {
				continue
			}
			if _, err := tx.ExecContext(ctx, tx.Rebind(`DELETE FROM artifact_status WHERE artifact_id = ?`), s.ArtifactID); err != nil {
				return 0, fmt.Errorf("dropping merged status: %w", err)
			}
		}
		if keptStatus != canon {
			if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE artifact_status SET artifact_id = ? WHERE artifact_id = ?`), canon, keptStatus); err != nil {
				return 0, fmt.Errorf("moving status: %w", err)
			}
		}
	}

	// 3. sbom_metadata: keep one row.
	var sbomIDs []string
	q, args, err = sqlx.In(`SELECT artifact_id FROM sbom_metadata WHERE artifact_id IN (?)`, members)
	if err != nil {
		return 0, err
	}
	if err := tx.SelectContext(ctx, &sbomIDs, tx.Rebind(q), args...); err != nil {
		return 0, fmt.Errorf("listing sbom_metadata: %w", err)
	}
	if len(sbomIDs) > 0 {
		sort.Strings(sbomIDs)
		keepSBOM := sbomIDs[0]
		for _, id := range sbomIDs {
			if id == survivor {
				keepSBOM = id
			}
		}
		for _, id := range sbomIDs {
			if id == canon {
				keepSBOM = id
			}
		}
		for _, id := range sbomIDs {
			if id == keepSBOM {
				continue
			}
			if _, err := tx.ExecContext(ctx, tx.Rebind(`DELETE FROM sbom_metadata WHERE artifact_id = ?`), id); err != nil {
				return 0, fmt.Errorf("dropping merged sbom_metadata: %w", err)
			}
		}
		if keepSBOM != canon {
			if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE sbom_metadata SET artifact_id = ? WHERE artifact_id = ?`), canon, keepSBOM); err != nil {
				return 0, fmt.Errorf("moving sbom_metadata: %w", err)
			}
		}
	}

	now := time.Now().UTC()
	for _, old := range legacy {
		// 4. Children.
		if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE scan_results SET artifact_id = ? WHERE artifact_id = ?`), canon, old); err != nil {
			return 0, fmt.Errorf("repointing scan_results: %w", err)
		}
		if err := repointVersionDiffs(ctx, tx, old, canon); err != nil {
			return 0, err
		}
		if err := mergeProjectUsage(ctx, tx, old, canon); err != nil {
			return 0, err
		}

		// 5. Legacy artifact row + audit (INSERT only; audit_log is never rewritten).
		if _, err := tx.ExecContext(ctx, tx.Rebind(`DELETE FROM artifacts WHERE id = ?`), old); err != nil {
			return 0, fmt.Errorf("deleting legacy artifact row: %w", err)
		}
		md, _ := json.Marshal(map[string]any{
			"migration":             "049",
			"canonical_artifact_id": canon,
			"status_kept_from":      keptStatus,
			"artifact_row_kept":     survivor,
		})
		if _, err := tx.ExecContext(ctx, tx.Rebind(`INSERT INTO audit_log (ts, event_type, artifact_id, reason, metadata_json, user_email)
			VALUES (?, ?, ?, ?, ?, ?)`),
			now, string(model.EventArtifactDeleted), old,
			fmt.Sprintf("artifact ID canonicalised by migration 049: merged into %s (NuGet ids and versions are case-insensitive)", canon),
			string(md), "migration:049"); err != nil {
			return 0, fmt.Errorf("auditing legacy artifact %s: %w", old, err)
		}
	}
	log.Info().Str("canonical_artifact_id", canon).Strs("legacy_ids", legacy).
		Str("status_kept_from", keptStatus).Str("artifact_row_kept", survivor).
		Msg("data migration 049: NuGet artifact merged")
	return len(legacy), nil
}

// repointVersionDiffs moves version_diff_results rows (both artifact_id and
// previous_artifact) from old to canon, dropping rows that would duplicate a
// row already on canon (uq_version_diff_pair; NULL model / prompt never
// collide, so plain equality is the index semantics).
func repointVersionDiffs(ctx context.Context, tx *sqlx.Tx, old, canon string) error {
	for _, col := range []struct{ moved, other string }{
		{"artifact_id", "previous_artifact"},
		{"previous_artifact", "artifact_id"},
	} {
		del := fmt.Sprintf(`DELETE FROM version_diff_results
			WHERE %[1]s = ? AND EXISTS (
				SELECT 1 FROM version_diff_results v2
				 WHERE v2.%[1]s = ? AND v2.%[2]s = version_diff_results.%[2]s
				   AND v2.ai_model_used = version_diff_results.ai_model_used
				   AND v2.ai_prompt_version = version_diff_results.ai_prompt_version)`, col.moved, col.other)
		if _, err := tx.ExecContext(ctx, tx.Rebind(del), old, canon); err != nil {
			return fmt.Errorf("dropping duplicate version_diff_results.%s: %w", col.moved, err)
		}
		upd := fmt.Sprintf(`UPDATE version_diff_results SET %[1]s = ? WHERE %[1]s = ?`, col.moved)
		if _, err := tx.ExecContext(ctx, tx.Rebind(upd), canon, old); err != nil {
			return fmt.Errorf("repointing version_diff_results.%s: %w", col.moved, err)
		}
	}
	return nil
}

// mergeProjectUsage moves artifact_project_usage rows from old to canon. A
// project that used both spellings keeps one row: earliest first use, latest
// last use, summed use count.
func mergeProjectUsage(ctx context.Context, tx *sqlx.Tx, old, canon string) error {
	type usage struct {
		ProjectID   int64     `db:"project_id"`
		FirstUsedAt time.Time `db:"first_used_at"`
		LastUsedAt  time.Time `db:"last_used_at"`
		UseCount    int64     `db:"use_count"`
	}
	load := func(id string) (map[int64]usage, error) {
		var rows []usage
		if err := tx.SelectContext(ctx, &rows, tx.Rebind(
			`SELECT project_id, first_used_at, last_used_at, use_count FROM artifact_project_usage WHERE artifact_id = ?`), id); err != nil {
			return nil, fmt.Errorf("listing artifact_project_usage: %w", err)
		}
		m := make(map[int64]usage, len(rows))
		for _, r := range rows {
			m[r.ProjectID] = r
		}
		return m, nil
	}
	oldRows, err := load(old)
	if err != nil || len(oldRows) == 0 {
		return err
	}
	canonRows, err := load(canon)
	if err != nil {
		return err
	}
	for pid, o := range oldRows {
		c, ok := canonRows[pid]
		if !ok {
			continue
		}
		first, last := c.FirstUsedAt, c.LastUsedAt
		if o.FirstUsedAt.Before(first) {
			first = o.FirstUsedAt
		}
		if o.LastUsedAt.After(last) {
			last = o.LastUsedAt
		}
		if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE artifact_project_usage
			SET first_used_at = ?, last_used_at = ?, use_count = ? WHERE artifact_id = ? AND project_id = ?`),
			first, last, c.UseCount+o.UseCount, canon, pid); err != nil {
			return fmt.Errorf("merging artifact_project_usage: %w", err)
		}
		if _, err := tx.ExecContext(ctx, tx.Rebind(`DELETE FROM artifact_project_usage WHERE artifact_id = ? AND project_id = ?`), old, pid); err != nil {
			return fmt.Errorf("dropping merged artifact_project_usage: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE artifact_project_usage SET artifact_id = ? WHERE artifact_id = ?`), canon, old); err != nil {
		return fmt.Errorf("repointing artifact_project_usage: %w", err)
	}
	return nil
}

// canonicalizeNuGetTagDigestHistory rewrites name and tag_or_version of NuGet
// tag_digest_history rows to the canonical form (the tag-mutability check
// looks them up by the canonical id / version now). A row that would
// duplicate an existing (ecosystem, name, tag_or_version, digest) is dropped;
// the kept row is the one with the lowest id.
func canonicalizeNuGetTagDigestHistory(ctx context.Context, tx *sqlx.Tx) error {
	type row struct {
		ID           int64  `db:"id"`
		Ecosystem    string `db:"ecosystem"`
		Name         string `db:"name"`
		TagOrVersion string `db:"tag_or_version"`
		Digest       string `db:"digest"`
	}
	var rows []row
	if err := tx.SelectContext(ctx, &rows,
		`SELECT id, ecosystem, name, tag_or_version, digest FROM tag_digest_history WHERE `+nugetEcosystemSQL+` ORDER BY id`); err != nil {
		return fmt.Errorf("listing tag_digest_history: %w", err)
	}
	key := func(eco, name, tag, digest string) string {
		return strings.Join([]string{eco, name, tag, digest}, "\x00")
	}
	taken := make(map[string]bool, len(rows))
	for _, r := range rows {
		taken[key(r.Ecosystem, r.Name, r.TagOrVersion, r.Digest)] = true
	}
	changed := 0
	for _, r := range rows {
		eco := scanner.Ecosystem(r.Ecosystem)
		name, tag := scanner.CanonicalPackageName(eco, r.Name), scanner.CanonicalVersion(eco, r.TagOrVersion)
		if name == r.Name && tag == r.TagOrVersion {
			continue
		}
		changed++
		k := key(r.Ecosystem, name, tag, r.Digest)
		delete(taken, key(r.Ecosystem, r.Name, r.TagOrVersion, r.Digest))
		if taken[k] {
			if _, err := tx.ExecContext(ctx, tx.Rebind(`DELETE FROM tag_digest_history WHERE id = ?`), r.ID); err != nil {
				return fmt.Errorf("dropping duplicate tag_digest_history %d: %w", r.ID, err)
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE tag_digest_history SET name = ?, tag_or_version = ? WHERE id = ?`),
			name, tag, r.ID); err != nil {
			return fmt.Errorf("rewriting tag_digest_history %d: %w", r.ID, err)
		}
		taken[k] = true
	}
	if changed > 0 {
		log.Info().Int("rows", changed).Msg("data migration 049: NuGet tag_digest_history canonicalised")
	}
	return nil
}
