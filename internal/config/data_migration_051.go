package config

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/jmoiron/sqlx"
	"github.com/rs/zerolog/log"

	"github.com/cloudfieldcz/shieldoo-gate/internal/model"
)

var m051Spec = dockerIDMigration{num: "051", kind: "upstream", blankTagSHA: true}

// migrateDockerUpstreamArtifactIDs (data migration 051, #415) rewrites the
// artifact ids of pull-through (upstream) Docker images from the legacy safe
// name (registry with '.'/':' -> '_', path with '/' -> '_', which maps
// docker.io/team_a/app and docker.io/team/a_app to the same id) to
// model.DockerUpstreamSafeName (injective). It follows migration 050
// (dockerMigrateGroups):
//
//   - The repositories a legacy name stands for are the upstream
//     docker_repositories rows with that legacy name, plus the repository an
//     artifact's upstream_url names (".../v2/<path>/manifests/<ref>", the
//     registry matched by its legacy prefix against the known registries), so
//     an artifact whose repository row is missing is still migrated.
//   - One repository: the artifact row and every dependent row move to the
//     new id. Several (a real collision): unless the tags name a single
//     owner, every candidate gets a copy of the artifact row and of its
//     artifact_status, so a quarantine (hard or soft) stays on all of them and
//     is never downgraded; the legacy row stays as history.
//   - Overrides: one repository -> renamed. Colliding: a DENY goes to every
//     candidate, an ALLOW only to a sole tag-based owner, else it is revoked.
//     An override whose legacy name has no known repository: a DENY is copied
//     to every repository name its legacy name can stand for
//     (m051Candidates), an ALLOW is revoked.
//   - tag_digest_history rows follow the name (copied to every candidate of a
//     collision).
//
// Cache objects are not moved: the cache key derives from the artifact id, so
// the first pull under the new id is a cache miss that re-fetches and
// re-scans. A tag can have moved upstream since it was cached, and the
// re-fetch compares the new manifest with the row's sha256
// (VerifyUpstreamIntegrity): a kept sha256 would turn every moved tag into a
// hard, irreversible INTEGRITY quarantine. The new row of a tag ref therefore
// gets sha256 '' (the re-fetch is a first download and is scanned in full); a
// digest ref (sha256:...) keeps its sha256, which a re-fetch must match.
// Statuses are kept as they are: a hard quarantine still refuses the pull
// before any fetch.
//
// Artifacts whose repository cannot be determined (no repository row and no
// usable upstream_url, e.g. synthetic typosquat rows) stay under their legacy
// id as history; the typosquat pre-scan re-evaluates the new name on every
// request. audit_log rows are never rewritten; every change writes an INSERT
// with user_email "migration:051". Idempotent.
func migrateDockerUpstreamArtifactIDs(ctx context.Context, db *sqlx.DB) error {
	var repos []m050Repo
	if err := db.SelectContext(ctx, &repos, `SELECT id, registry, name FROM docker_repositories WHERE registry <> '' ORDER BY id`); err != nil {
		return fmt.Errorf("listing upstream docker repositories: %w", err)
	}
	registries := map[string]bool{"docker.io": true}
	groups := map[string][]m050Repo{}
	add := func(r m050Repo) {
		legacy := model.LegacyDockerUpstreamSafeName(r.Registry, r.Name)
		for _, g := range groups[legacy] {
			if g.Registry == r.Registry && g.Name == r.Name {
				return
			}
		}
		r.Safe = model.DockerUpstreamSafeName(r.Registry, r.Name)
		groups[legacy] = append(groups[legacy], r)
	}
	for _, r := range repos {
		registries[r.Registry] = true
		add(r)
	}

	// Repositories named by the artifacts' upstream URLs.
	var arts []struct {
		Name        string `db:"name"`
		UpstreamURL string `db:"upstream_url"`
	}
	if err := db.SelectContext(ctx, &arts, `SELECT DISTINCT name, upstream_url FROM artifacts
		WHERE ecosystem = 'docker' AND name NOT LIKE '\_%' ESCAPE '\' AND upstream_url <> '' ORDER BY name, upstream_url`); err != nil {
		return fmt.Errorf("listing legacy upstream docker artifacts: %w", err)
	}
	for _, a := range arts {
		if reg, path, ok := m051RepoFromUpstream(a.Name, a.UpstreamURL, registries); ok {
			add(m050Repo{Registry: reg, Name: path})
			registries[reg] = true
		}
	}

	if err := dockerMigrateGroups(ctx, db, m051Spec, groups); err != nil {
		return err
	}
	if err := m051RewriteDigestHistory(ctx, db, groups); err != nil {
		return fmt.Errorf("rewriting tag_digest_history: %w", err)
	}
	return m051RewriteOrphanOverrides(ctx, db, groups, registries)
}

// m051RepoFromUpstream returns the repository whose manifest URL produced the
// legacy-named artifact: the path from ".../v2/<path>/manifests/<ref>" and the
// only registry whose legacy form prefixes legacyName. Candidates are the
// known registries and the URL's host (Docker Hub hosts mapped to
// "docker.io"), so a row on another registry whose repository row is missing
// still resolves; a hard quarantine on it then follows it to the new id.
func m051RepoFromUpstream(legacyName, upstreamURL string, registries map[string]bool) (string, string, bool) {
	u, err := url.Parse(upstreamURL)
	if err != nil {
		return "", "", false
	}
	p := u.Path
	i := strings.Index(p, "/v2/")
	j := strings.LastIndex(p, "/manifests/")
	if i < 0 || j <= i+len("/v2/") {
		return "", "", false
	}
	path := p[i+len("/v2/") : j]
	candidates := make(map[string]bool, len(registries)+1)
	for reg := range registries {
		candidates[reg] = true
	}
	switch host := strings.ToLower(u.Host); host {
	case "":
	case "registry-1.docker.io", "index.docker.io", "registry.hub.docker.com":
		candidates["docker.io"] = true
	default:
		candidates[host] = true
	}
	var found []string
	for reg := range candidates {
		if model.LegacyDockerUpstreamSafeName(reg, path) == legacyName {
			found = append(found, reg)
		}
	}
	if len(found) != 1 {
		return "", "", false
	}
	return found[0], path, true
}

// m051MaxSplits caps the candidates of one legacy name (2^underscores).
const m051MaxSplits = 8

// dockerPathRe is the Docker distribution repository path grammar.
var dockerPathRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)

// m051Candidates returns every (registry, path) whose legacy safe name is
// legacyName, for the known registries: each '_' of the path part may have
// been a '/' or a '_'. ok is false when a registry matches with more than
// m051MaxSplits underscores (too many candidates to enumerate).
func m051Candidates(legacyName string, registries map[string]bool) ([]m050Repo, bool) {
	regs := make([]string, 0, len(registries))
	for r := range registries {
		regs = append(regs, r)
	}
	sort.Strings(regs)
	var out []m050Repo
	for _, reg := range regs {
		prefix := model.LegacyDockerUpstreamSafeName(reg, "")
		if !strings.HasPrefix(legacyName, prefix) {
			continue
		}
		rest := strings.TrimPrefix(legacyName, prefix)
		parts := strings.Split(rest, "_")
		k := len(parts) - 1
		if k > m051MaxSplits {
			return nil, false
		}
		for mask := 0; mask < 1<<k; mask++ {
			var b strings.Builder
			b.WriteString(parts[0])
			for i := 1; i <= k; i++ {
				if mask&(1<<(i-1)) != 0 {
					b.WriteByte('/')
				} else {
					b.WriteByte('_')
				}
				b.WriteString(parts[i])
			}
			path := b.String()
			if !dockerPathRe.MatchString(path) || (reg == "docker.io" && !strings.Contains(path, "/")) {
				continue
			}
			out = append(out, m050Repo{Registry: reg, Name: path, Safe: model.DockerUpstreamSafeName(reg, path)})
		}
	}
	return out, true
}

// m051RewriteDigestHistory moves the tag_digest_history rows of every legacy
// name to its repository's new name; for a collision they are copied to every
// candidate and the legacy rows stay.
func m051RewriteDigestHistory(ctx context.Context, db *sqlx.DB, groups map[string][]m050Repo) error {
	for legacy, group := range groups {
		tx, err := db.BeginTxx(ctx, nil)
		if err != nil {
			return err
		}
		if len(group) == 1 {
			_, err = tx.ExecContext(ctx, tx.Rebind(`UPDATE tag_digest_history SET name = ? WHERE ecosystem = 'docker' AND name = ?`), group[0].Safe, legacy)
		} else {
			for _, r := range group {
				if _, err = tx.ExecContext(ctx, tx.Rebind(`INSERT INTO tag_digest_history (ecosystem, name, tag_or_version, digest, first_seen_at)
					SELECT h.ecosystem, ?, h.tag_or_version, h.digest, h.first_seen_at FROM tag_digest_history h
					WHERE h.ecosystem = 'docker' AND h.name = ?
					  AND NOT EXISTS (SELECT 1 FROM tag_digest_history n WHERE n.ecosystem = 'docker' AND n.name = ?
					                  AND n.tag_or_version = h.tag_or_version AND n.digest = h.digest)`), r.Safe, legacy, r.Safe); err != nil {
					break
				}
			}
		}
		if err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("%s: %w", legacy, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// m051RewriteOrphanOverrides handles active docker overrides on a legacy
// upstream name that no known repository has (dockerMigrateGroups already
// moved the others): a DENY is copied to every candidate repository name
// (m051Candidates) so it keeps blocking whichever repository it meant; an
// ALLOW is revoked (its target is unknown, so keeping it could over-grant).
// A DENY without candidates stays unchanged (it no longer applies) and gets an
// ARTIFACT_ID_MIGRATED audit row naming it, so the admin can re-create it
// under the image's "_pull_" name (docs/deployment.md upgrade notes).
func m051RewriteOrphanOverrides(ctx context.Context, db *sqlx.DB, groups map[string][]m050Repo, registries map[string]bool) error {
	var all []struct {
		ID        int64         `db:"id"`
		Name      string        `db:"name"`
		Kind      string        `db:"kind"`
		ProjectID sql.NullInt64 `db:"project_id"`
	}
	if err := db.SelectContext(ctx, &all, `SELECT id, name, kind, project_id FROM policy_overrides
		WHERE ecosystem = 'docker' AND revoked = FALSE AND name NOT LIKE '\_%' ESCAPE '\' ORDER BY id`); err != nil {
		return err
	}
	for _, o := range all {
		if _, known := groups[o.Name]; known {
			continue // a known repository's name: dockerMigrateGroups handled it
		}
		var targets []m050Repo
		why := ""
		if o.Kind == "deny" {
			cands, ok := m051Candidates(o.Name, registries)
			if !ok || len(cands) == 0 {
				log.Warn().Int64("override", o.ID).Str("name", o.Name).
					Msg("migration 051: DENY on a legacy docker name with no candidate repository left unchanged; it no longer applies")
				if err := m051AuditUnmappedDeny(ctx, db, o.ID, o.Name, o.ProjectID, ok); err != nil {
					return fmt.Errorf("override %d: %w", o.ID, err)
				}
				continue
			}
			targets = cands
		} else {
			why = fmt.Sprintf("no known upstream repository has the legacy docker name %s", o.Name)
		}
		tx, err := db.BeginTxx(ctx, nil)
		if err != nil {
			return err
		}
		if err := dockerApplyOverride(ctx, tx, m051Spec, o.ID, o.ProjectID, o.Name, targets, why); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("override %d: %w", o.ID, err)
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// m051AuditUnmappedDeny writes the audit row of a DENY override that 051
// could not move (no candidate repository, or too many to enumerate). The
// override is not changed; idempotent (one row per override).
func m051AuditUnmappedDeny(ctx context.Context, db *sqlx.DB, id int64, name string, projectID sql.NullInt64, enumerable bool) error {
	var n int
	if err := db.GetContext(ctx, &n, db.Rebind(`SELECT COUNT(*) FROM audit_log
		WHERE user_email = 'migration:051' AND event_type = ? AND reason LIKE ?`),
		string(model.EventArtifactIDMigrated), fmt.Sprintf("migration 051: DENY override #%d %%", id)); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	why := "no known registry matches it"
	if !enumerable {
		why = fmt.Sprintf("it has more than %d underscores to resolve", m051MaxSplits)
	}
	var pid *int64
	if projectID.Valid {
		pid = &projectID.Int64
	}
	tx, err := db.BeginTxx(ctx, nil)
	if err != nil {
		return err
	}
	if err := dockerMigAudit(ctx, tx, m051Spec, string(model.EventArtifactIDMigrated), "",
		fmt.Sprintf("migration 051: DENY override #%d on legacy docker name %s left unchanged (%s); it no longer applies, re-create it with the image's _pull_ name", id, name, why), pid,
		map[string]any{"override_id": id, "name": name, "action": "deny_unmapped"}); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}
