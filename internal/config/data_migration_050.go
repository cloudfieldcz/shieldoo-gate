package config

import (
	"context"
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
// Policy overrides on the legacy name are renamed; for a colliding name they
// are copied to every colliding repository (the override applied to all of
// them before). audit_log rows are never rewritten. Each rewritten artifact
// id and override writes one ARTIFACT_ID_MIGRATED audit row (INSERT, same
// transaction, user_email "migration:050"). Idempotent: an id whose new form
// already exists is skipped.
func migrateDockerInternalArtifactIDs(ctx context.Context, db *sqlx.DB) error {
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

func m050Audit(ctx context.Context, tx *sqlx.Tx, artifactID, reason string, projectID *int64, meta map[string]any) error {
	meta["migration"] = "050"
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, tx.Rebind(`INSERT INTO audit_log (ts, event_type, artifact_id, reason, metadata_json, user_email, project_id)
		VALUES (?, ?, ?, ?, ?, 'migration:050', ?)`),
		time.Now().UTC(), string(model.EventArtifactIDMigrated), artifactID, reason, string(b), projectID)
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
		if err := m050Audit(ctx, tx, t.id,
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

func m050RewriteOverrides(ctx context.Context, db *sqlx.DB, legacy string, group []m050Repo) error {
	var ids []int64
	if err := db.SelectContext(ctx, &ids,
		db.Rebind(`SELECT id FROM policy_overrides WHERE ecosystem = 'docker' AND name = ? ORDER BY id`), legacy); err != nil {
		return err
	}
	for _, id := range ids {
		var projectID *int64
		if err := db.GetContext(ctx, &projectID, db.Rebind(`SELECT project_id FROM policy_overrides WHERE id = ?`), id); err != nil {
			return err
		}
		tx, err := db.BeginTxx(ctx, nil)
		if err != nil {
			return err
		}
		for i, r := range group {
			safe := model.DockerInternalSafeName(r.Name)
			newID := id
			if i == 0 {
				_, err = tx.ExecContext(ctx, tx.Rebind(`UPDATE policy_overrides SET name = ? WHERE id = ?`), safe, id)
			} else {
				err = tx.QueryRowContext(ctx, tx.Rebind(`INSERT INTO policy_overrides
					(ecosystem, name, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked, revoked_at)
					SELECT ecosystem, ?, version, scope, project_id, kind, reason, created_by, created_at, expires_at, revoked, revoked_at
					FROM policy_overrides WHERE id = ? RETURNING id`), safe, id).Scan(&newID)
			}
			if err == nil {
				err = m050Audit(ctx, tx, "",
					fmt.Sprintf("migration 050: override %d name %s -> %s (override %d)", id, legacy, safe, newID), projectID,
					map[string]any{"override_id": newID, "source_override_id": id, "old_name": legacy, "repo_id": r.ID})
			}
			if err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("override %d: %w", id, err)
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}
