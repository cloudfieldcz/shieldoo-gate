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
)

// migrateDockerInternalArtifactIDs (data migration 050, #414) rewrites the
// artifact ids of internal (pushed) Docker images from the legacy safe name
// ("_internal_" + name with '/' -> '_', which maps team_a/app and team/a_app to
// the same id) to model.DockerInternalSafeName (injective).
//
// For every legacy artifact id the owning repositories are:
//   - the only internal repository with that legacy safe name; else
//   - the only one whose docker_tags point at the id; else (ambiguous: tagged
//     in several colliding repositories, or in none)
//   - every colliding repository.
//
// One owner: the artifact row is copied under the new id and name, every
// dependent row is repointed, and the legacy row is deleted. Several owners:
// each gets a copy of the artifact row and of its artifact_status row, so a
// quarantine (hard or soft) stays on every repository that may have been
// affected; tags and blob refs move per repository; the legacy row stays as
// history. A status is copied verbatim, never downgraded.
//
// Active docker overrides on a legacy name (m050RewriteOverrides): with one
// repository they are renamed. For a colliding name a DENY is renamed/copied to
// every colliding repository (it applied to all of them before); an ALLOW only
// goes to the sole tag-based owner (the only colliding repository with a tag,
// or with the override's tag for a version-scoped override), else it is
// revoked — copying it would keep the over-grant.
//
// Step 0 deletes content-less internal repository rows (m050DeletePhantomRepos)
// first, so a phantom row never makes a legacy id look ambiguous.
//
// audit_log rows are never rewritten. Each rewritten artifact id writes one
// ARTIFACT_ID_MIGRATED audit row, each override change one OVERRIDE_RENAMED /
// OVERRIDE_CREATED / OVERRIDE_REVOKED row, and each deleted phantom row one
// ARTIFACT_ID_MIGRATED row with the repository in metadata (INSERT, same
// transaction, user_email "migration:050"). Idempotent: an id whose new form
// already exists is skipped.
func migrateDockerInternalArtifactIDs(ctx context.Context, db *sqlx.DB) error {
	if err := m050DeletePhantomRepos(ctx, db); err != nil {
		return fmt.Errorf("deleting phantom internal repositories: %w", err)
	}
	var repos []m050Repo
	if err := db.SelectContext(ctx, &repos, `SELECT id, name FROM docker_repositories WHERE registry = '' ORDER BY id`); err != nil {
		return fmt.Errorf("listing internal docker repositories: %w", err)
	}
	groups := map[string][]m050Repo{}
	for _, r := range repos {
		legacy := model.LegacyDockerInternalSafeName(r.Name)
		groups[legacy] = append(groups[legacy], r)
	}
	legacyNames := make([]string, 0, len(groups))
	for l := range groups {
		legacyNames = append(legacyNames, l)
	}
	sort.Strings(legacyNames)

	for _, legacy := range legacyNames {
		group := groups[legacy]
		var ids []string
		if err := db.SelectContext(ctx, &ids,
			db.Rebind(`SELECT id FROM artifacts WHERE ecosystem = 'docker' AND name = ? ORDER BY id`), legacy); err != nil {
			return fmt.Errorf("listing artifacts of %s: %w", legacy, err)
		}
		for _, oldID := range ids {
			prefix := "docker:" + legacy + ":"
			if !strings.HasPrefix(oldID, prefix) {
				continue
			}
			ref := strings.TrimPrefix(oldID, prefix)
			owners := group
			if len(group) > 1 {
				var tagged []int64
				if err := db.SelectContext(ctx, &tagged,
					db.Rebind(`SELECT DISTINCT repo_id FROM docker_tags WHERE artifact_id = ?`), oldID); err != nil {
					return fmt.Errorf("listing tag owners of %s: %w", oldID, err)
				}
				var byTag []m050Repo
				for _, r := range group {
					for _, id := range tagged {
						if r.ID == id {
							byTag = append(byTag, r)
						}
					}
				}
				if len(byTag) == 1 {
					owners = byTag
				}
			}
			targets := make([]m050Target, 0, len(owners))
			for _, r := range owners {
				safe := model.DockerInternalSafeName(r.Name)
				targets = append(targets, m050Target{repoID: r.ID, name: safe, id: "docker:" + safe + ":" + ref})
			}
			if err := m050RewriteArtifact(ctx, db, oldID, targets); err != nil {
				return fmt.Errorf("rewriting %s: %w", oldID, err)
			}
		}
		if err := m050RewriteOverrides(ctx, db, legacy, group); err != nil {
			return fmt.Errorf("rewriting overrides of %s: %w", legacy, err)
		}
	}
	return nil
}

type m050Repo struct {
	ID   int64  `db:"id"`
	Name string `db:"name"`
}

type m050Target struct {
	repoID int64
	name   string // new safe name
	id     string // new artifact id
}

func m050Audit(ctx context.Context, tx *sqlx.Tx, eventType, artifactID, reason string, projectID *int64, meta map[string]any) error {
	meta["migration"] = "050"
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, tx.Rebind(`INSERT INTO audit_log (ts, event_type, artifact_id, reason, metadata_json, user_email, project_id)
		VALUES (?, ?, ?, ?, ?, 'migration:050', ?)`),
		time.Now().UTC(), eventType, artifactID, reason, string(b), projectID)
	return err
}

func m050RewriteArtifact(ctx context.Context, db *sqlx.DB, oldID string, targets []m050Target) error {
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	exec := func(q string, args ...any) error {
		_, err := tx.ExecContext(ctx, tx.Rebind(q), args...)
		return err
	}
	exists := func(id string) (bool, error) {
		var n int
		err := tx.GetContext(ctx, &n, tx.Rebind(`SELECT COUNT(*) FROM artifacts WHERE id = ?`), id)
		return n > 0, err
	}

	moved := 0
	for _, t := range targets {
		ok, err := exists(t.id)
		if err != nil {
			return err
		}
		if ok {
			log.Warn().Str("old", oldID).Str("new", t.id).Msg("migration 050: new artifact id already exists, skipping")
			continue
		}
		if err := exec(`INSERT INTO artifacts (id, ecosystem, name, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path)
			SELECT ?, ecosystem, ?, version, upstream_url, sha256, size_bytes, cached_at, last_accessed_at, storage_path
			FROM artifacts WHERE id = ?`, t.id, t.name, oldID); err != nil {
			return fmt.Errorf("copy artifact row: %w", err)
		}
		if len(targets) == 1 {
			// Sole owner: repoint every dependent row (audit_log excluded).
			for _, q := range []string{
				`UPDATE scan_results           SET artifact_id = ?          WHERE artifact_id = ?`,
				`UPDATE artifact_status        SET artifact_id = ?          WHERE artifact_id = ?`,
				`UPDATE version_diff_results   SET artifact_id = ?          WHERE artifact_id = ?`,
				`UPDATE version_diff_results   SET previous_artifact = ?    WHERE previous_artifact = ?`,
				`UPDATE artifact_project_usage SET artifact_id = ?          WHERE artifact_id = ?`,
				`UPDATE sbom_metadata          SET artifact_id = ?          WHERE artifact_id = ?`,
				`UPDATE docker_manifest_meta   SET artifact_id = ?          WHERE artifact_id = ?`,
				`UPDATE docker_tags            SET artifact_id = ?          WHERE artifact_id = ?`,
			} {
				if err := exec(q, t.id, oldID); err != nil {
					return fmt.Errorf("repoint %q: %w", q, err)
				}
			}
			if err := exec(`UPDATE docker_blob_refs SET manifest_artifact_id = ? WHERE manifest_artifact_id = ? AND repo_id = ?`, t.id, oldID, t.repoID); err != nil {
				return fmt.Errorf("repoint blob refs: %w", err)
			}
			// Refs of the legacy id in another (colliding) repository have no
			// owner any more: drop them, so those layers fail closed.
			if err := exec(`DELETE FROM docker_blob_refs WHERE manifest_artifact_id = ?`, oldID); err != nil {
				return fmt.Errorf("drop foreign blob refs: %w", err)
			}
			if err := exec(`DELETE FROM artifacts WHERE id = ?`, oldID); err != nil {
				return fmt.Errorf("delete legacy artifact row: %w", err)
			}
		} else {
			// Ambiguous owner: each repository gets the status (a quarantine
			// stays on all of them); tags and refs move per repository.
			if err := exec(`INSERT INTO artifact_status (artifact_id, status, quarantine_reason, quarantined_at, released_at, rescan_due_at, last_scan_id)
				SELECT ?, status, quarantine_reason, quarantined_at, released_at, rescan_due_at, last_scan_id
				FROM artifact_status WHERE artifact_id = ?`, t.id, oldID); err != nil {
				return fmt.Errorf("copy artifact status: %w", err)
			}
			if err := exec(`UPDATE docker_tags SET artifact_id = ? WHERE artifact_id = ? AND repo_id = ?`, t.id, oldID, t.repoID); err != nil {
				return fmt.Errorf("repoint tags: %w", err)
			}
			if err := exec(`UPDATE docker_blob_refs SET manifest_artifact_id = ? WHERE manifest_artifact_id = ? AND repo_id = ?`, t.id, oldID, t.repoID); err != nil {
				return fmt.Errorf("repoint blob refs: %w", err)
			}
		}
		if err := m050Audit(ctx, tx, string(model.EventArtifactIDMigrated), t.id,
			fmt.Sprintf("migration 050: internal docker artifact id %s -> %s", oldID, t.id), nil,
			map[string]any{"old_artifact_id": oldID, "repo_id": t.repoID, "ambiguous": len(targets) > 1}); err != nil {
			return fmt.Errorf("audit: %w", err)
		}
		moved++
	}
	if moved == 0 {
		return nil
	}
	return tx.Commit()
}

// m050DeletePhantomRepos deletes internal repository rows that hold no
// content: no tag, no upload, no blob ref and no untagged artifact under the
// repository's legacy or new safe name. Gates before #414 created such a row on every manifest GET
// of a push-allowed name (e.g. bitnami/redis); with #414 a known internal
// repository no longer falls through to upstream, so the row would break
// pull-through of that name. A repository whose only trace is an (untagged)
// quarantined artifact is kept, so its quarantine follows it to the new id
// (shared by colliding rows, it stays on all of them).
func m050DeletePhantomRepos(ctx context.Context, db *sqlx.DB) error {
	var repos []m050Repo
	if err := db.SelectContext(ctx, &repos, `SELECT r.id, r.name FROM docker_repositories r
		WHERE r.registry = ''
		  AND NOT EXISTS (SELECT 1 FROM docker_tags t WHERE t.repo_id = r.id)
		  AND NOT EXISTS (SELECT 1 FROM docker_blob_uploads u WHERE u.repo_id = r.id)
		  AND NOT EXISTS (SELECT 1 FROM docker_blob_refs b WHERE b.repo_id = r.id)
		ORDER BY r.id`); err != nil {
		return err
	}
	for _, r := range repos {
		var n int
		// An untagged legacy artifact under this name may belong to this row
		// (a quarantined push has no tag); a tagged one belongs to its tag's
		// repository.
		if err := db.GetContext(ctx, &n, db.Rebind(`SELECT COUNT(*) FROM artifacts a
			WHERE a.ecosystem = 'docker' AND a.name IN (?, ?)
			  AND NOT EXISTS (SELECT 1 FROM docker_tags t WHERE t.artifact_id = a.id)`),
			model.LegacyDockerInternalSafeName(r.Name), model.DockerInternalSafeName(r.Name)); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		tx, err := db.BeginTxx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, tx.Rebind(`DELETE FROM docker_repositories WHERE id = ?`), r.ID); err == nil {
			err = m050Audit(ctx, tx, string(model.EventArtifactIDMigrated), "",
				fmt.Sprintf("migration 050: deleted content-less internal docker repository %s (id %d)", r.Name, r.ID), nil,
				map[string]any{"deleted_repo_id": r.ID, "repo_name": r.Name})
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("repository %d: %w", r.ID, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// m050RewriteOverrides moves the active docker overrides on a legacy name to
// the new names; see migrateDockerInternalArtifactIDs for the rules.
func m050RewriteOverrides(ctx context.Context, db *sqlx.DB, legacy string, group []m050Repo) error {
	type override struct {
		ID        int64         `db:"id"`
		Kind      string        `db:"kind"`
		Version   string        `db:"version"`
		Scope     string        `db:"scope"`
		ProjectID sql.NullInt64 `db:"project_id"`
	}
	var all []override
	if err := db.SelectContext(ctx, &all, db.Rebind(`SELECT id, kind, version, scope, project_id FROM policy_overrides
		WHERE ecosystem = 'docker' AND name = ? AND revoked = FALSE ORDER BY id`), legacy); err != nil {
		return err
	}
	for _, o := range all {
		targets := group
		why := ""
		if len(group) > 1 && o.Kind != "deny" {
			var owners []m050Repo
			for _, r := range group {
				q, args := `SELECT COUNT(*) FROM docker_tags WHERE repo_id = ?`, []any{r.ID}
				if o.Version != "" {
					q, args = q+` AND tag = ?`, append(args, o.Version)
				}
				var n int
				if err := db.GetContext(ctx, &n, db.Rebind(q), args...); err != nil {
					return err
				}
				if n > 0 {
					owners = append(owners, r)
				}
			}
			targets = owners
			if len(owners) != 1 {
				targets = nil
				why = fmt.Sprintf("legacy docker name %s is shared by %d internal repositories and the ALLOW has no single owner", legacy, len(group))
			}
		}

		tx, err := db.BeginTxx(ctx, nil)
		if err != nil {
			return err
		}
		err = m050ApplyOverride(ctx, tx, o.ID, o.ProjectID, legacy, targets, why)
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("override %d: %w", o.ID, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func m050ApplyOverride(ctx context.Context, tx *sqlx.Tx, id int64, projectID sql.NullInt64, legacy string, targets []m050Repo, why string) error {
	var pid *int64
	if projectID.Valid {
		pid = &projectID.Int64
	}
	if len(targets) == 0 {
		if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE policy_overrides SET revoked = TRUE, revoked_at = ?, reason = reason || ?
			WHERE id = ? AND revoked = FALSE`), time.Now().UTC(), " (revoked by migration 050: "+why+")", id); err != nil {
			return err
		}
		return m050Audit(ctx, tx, string(model.EventOverrideRevoked), "",
			fmt.Sprintf("override #%d revoked by migration 050: %s", id, why), pid,
			map[string]any{"override_id": id, "name": legacy, "reason": why})
	}
	for i, r := range targets {
		safe := model.DockerInternalSafeName(r.Name)
		if i == 0 {
			if _, err := tx.ExecContext(ctx, tx.Rebind(`UPDATE policy_overrides SET name = ? WHERE id = ?`), safe, id); err != nil {
				return err
			}
			if err := m050Audit(ctx, tx, string(model.EventOverrideRenamed), "",
				fmt.Sprintf("override #%d renamed by migration 050: %s -> %s (internal docker artifact id)", id, legacy, safe), pid,
				map[string]any{"override_id": id, "old_name": legacy, "new_name": safe, "repo_id": r.ID}); err != nil {
				return err
			}
			continue
		}
		var newID int64
		if err := tx.QueryRowContext(ctx, tx.Rebind(`INSERT INTO policy_overrides
			(ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked, revoked_at)
			SELECT ecosystem, ?, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked, revoked_at
			FROM policy_overrides WHERE id = ? RETURNING id`), safe, id).Scan(&newID); err != nil {
			return err
		}
		if err := m050Audit(ctx, tx, string(model.EventOverrideCreated), "",
			fmt.Sprintf("override #%d created by migration 050 from #%d: DENY on %s copied to %s (colliding internal docker name)", newID, id, legacy, safe), pid,
			map[string]any{"override_id": newID, "source_override_id": id, "old_name": legacy, "new_name": safe, "repo_id": r.ID}); err != nil {
			return err
		}
	}
	return nil
}
