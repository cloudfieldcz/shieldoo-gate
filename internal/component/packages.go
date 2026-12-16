package component

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/cloudfieldcz/shieldoo-gate/internal/scanner/manifest"
)

// PackageRef identifies a package in gate terms (artifacts.ecosystem / name /
// version shape). Name is the lowercased match key; build it with
// NormalizePackageRef or PackageRefFromPURL. Empty Version means "any version"
// in ComponentsForPackages lookups.
type PackageRef struct {
	Ecosystem string
	Name      string
	Version   string
}

// ComponentRef is the lightweight component identity returned by
// package -> component lookups.
type ComponentRef struct {
	ID           int64  `db:"component_id" json:"id"`
	ProjectID    int64  `db:"project_id" json:"project_id"`
	ProjectLabel string `db:"project_label" json:"project_label"`
	Name         string `db:"component_name" json:"name"`
	DisplayName  string `db:"display_name" json:"display_name,omitempty"`
}

// NormalizePackageRef builds the match key for an artifact row: lowercased
// ecosystem and name (PEP 503 for pypi), trimmed version.
func NormalizePackageRef(ecosystem, name, version string) PackageRef {
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	n := strings.ToLower(strings.TrimSpace(name))
	if eco == "pypi" {
		n = pep503(n)
	}
	return PackageRef{Ecosystem: eco, Name: n, Version: strings.TrimSpace(version)}
}

// pep503 collapses runs of '.', '-', '_' into a single '-'.
func pep503(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range name {
		if r == '.' || r == '_' || r == '-' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		prevDash = false
		b.WriteRune(r)
	}
	return b.String()
}

// purlTypeToEcosystem maps purl types to gate ecosystem ids. Docker/OS
// package types are deliberately absent: they never match proxied artifacts.
var purlTypeToEcosystem = map[string]string{
	"pypi":   "pypi",
	"npm":    "npm",
	"maven":  "maven",
	"nuget":  "nuget",
	"gem":    "rubygems",
	"golang": "go",
}

// PackageRefFromPURL converts a versioned Package URL into a normalized
// PackageRef. Returns false for unsupported types, missing versions or
// malformed input.
func PackageRefFromPURL(purl string) (PackageRef, bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return PackageRef{}, false
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	typ, path, ok := strings.Cut(rest, "/")
	if !ok {
		return PackageRef{}, false
	}
	eco, ok := purlTypeToEcosystem[strings.ToLower(typ)]
	if !ok {
		return PackageRef{}, false
	}
	at := strings.LastIndexByte(path, '@')
	if at <= 0 || at == len(path)-1 {
		return PackageRef{}, false
	}
	version, err := url.PathUnescape(path[at+1:])
	if err != nil {
		return PackageRef{}, false
	}
	segs := strings.Split(strings.Trim(path[:at], "/"), "/")
	for i, s := range segs {
		if segs[i], err = url.PathUnescape(s); err != nil || segs[i] == "" {
			return PackageRef{}, false
		}
	}
	name := segs[len(segs)-1]
	ns := strings.Join(segs[:len(segs)-1], "/")
	switch eco {
	case "maven":
		if ns == "" {
			return PackageRef{}, false
		}
		name = ns + ":" + name
	case "npm", "go":
		if ns != "" {
			name = ns + "/" + name
		}
	}
	return NormalizePackageRef(eco, name, version), true
}

// PackageRefsFromSBOM extracts the deduplicated, sorted package inventory of a
// CycloneDX SBOM. Callers must pass bytes whose SHA-256 was already verified.
func PackageRefsFromSBOM(body []byte) ([]PackageRef, error) {
	comps, err := manifest.ParseCycloneDXComponents(body)
	if err != nil {
		return nil, err
	}
	seen := make(map[PackageRef]struct{}, len(comps))
	out := make([]PackageRef, 0, len(comps))
	for _, c := range comps {
		ref, ok := PackageRefFromPURL(c.Purl)
		if !ok {
			continue
		}
		if _, dup := seen[ref]; dup {
			continue
		}
		seen[ref] = struct{}{}
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	return out, nil
}

// ReplaceComponentPackages atomically swaps a component's package inventory.
func (s *Store) ReplaceComponentPackages(ctx context.Context, componentID int64, pkgs []PackageRef) error {
	tx, err := s.db.BeginTxx(ctx, nil)
	if err != nil {
		return fmt.Errorf("component_packages: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	if _, err := tx.ExecContext(ctx, `DELETE FROM component_packages WHERE component_id = ?`, componentID); err != nil {
		return fmt.Errorf("component_packages: delete: %w", err)
	}
	const batchSize = 200
	for start := 0; start < len(pkgs); start += batchSize {
		end := min(start+batchSize, len(pkgs))
		placeholders := make([]string, 0, end-start)
		args := make([]any, 0, (end-start)*4)
		for _, p := range pkgs[start:end] {
			placeholders = append(placeholders, "(?, ?, ?, ?)")
			args = append(args, componentID, p.Ecosystem, p.Name, p.Version)
		}
		q := `INSERT INTO component_packages (component_id, ecosystem, name, version) VALUES ` +
			strings.Join(placeholders, ",")
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return fmt.Errorf("component_packages: insert: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("component_packages: commit: %w", err)
	}
	return nil
}

// ComponentsForPackages returns, for each requested ref, the enabled
// components whose latest SBOM lists that package, ordered by project label
// and component name. Refs must be normalized (NormalizePackageRef); an empty
// Version matches any version. Refs without a match are absent from the map.
//
// projectIDs restricts the result to components of those projects; the filter
// is applied in SQL so other projects' rows are never loaded. nil means every
// project (the global artifact list); an empty non-nil slice matches nothing.
// One query per 500 distinct names — safe for a page of artifacts.
func (s *Store) ComponentsForPackages(ctx context.Context, refs []PackageRef, projectIDs []int64) (map[PackageRef][]ComponentRef, error) {
	out := make(map[PackageRef][]ComponentRef)
	if len(refs) == 0 || (projectIDs != nil && len(projectIDs) == 0) {
		return out, nil
	}
	projectFilter := ""
	if projectIDs != nil {
		projectFilter = ` AND c.project_id IN (?` + strings.Repeat(", ?", len(projectIDs)-1) + `)`
	}
	type ecoName struct{ eco, name string }
	wanted := make(map[ecoName][]PackageRef)
	names := make([]string, 0, len(refs))
	for _, r := range refs {
		k := ecoName{r.Ecosystem, r.Name}
		if _, ok := wanted[k]; !ok {
			names = append(names, r.Name)
		}
		wanted[k] = append(wanted[k], r)
	}
	names = dedupeStrings(names)

	type row struct {
		Ecosystem string `db:"ecosystem"`
		PkgName   string `db:"pkg_name"`
		Version   string `db:"version"`
		ComponentRef
	}
	seen := make(map[PackageRef]map[int64]struct{})
	const chunk = 500
	for start := 0; start < len(names); start += chunk {
		part := names[start:min(start+chunk, len(names))]
		args := make([]any, 0, len(part)+len(projectIDs))
		for _, n := range part {
			args = append(args, n)
		}
		for _, id := range projectIDs {
			args = append(args, id)
		}
		var rows []row
		err := s.db.SelectContext(ctx, &rows,
			`SELECT cp.ecosystem, cp.name AS pkg_name, cp.version,
			        c.id AS component_id, c.project_id, p.label AS project_label,
			        c.name AS component_name, COALESCE(c.display_name, '') AS display_name
			   FROM component_packages cp
			   JOIN components c ON c.id = cp.component_id
			   JOIN projects p ON p.id = c.project_id
			  WHERE c.enabled = TRUE
			    AND cp.name IN (?`+strings.Repeat(", ?", len(part)-1)+`)`+projectFilter+`
			  ORDER BY p.label, c.name, c.id`, args...)
		if err != nil {
			return nil, fmt.Errorf("component_packages: lookup: %w", err)
		}
		for _, r := range rows {
			for _, ref := range wanted[ecoName{r.Ecosystem, r.PkgName}] {
				if ref.Version != "" && ref.Version != r.Version {
					continue
				}
				if seen[ref] == nil {
					seen[ref] = make(map[int64]struct{})
				}
				if _, dup := seen[ref][r.ComponentRef.ID]; dup {
					continue
				}
				seen[ref][r.ComponentRef.ID] = struct{}{}
				out[ref] = append(out[ref], r.ComponentRef)
			}
		}
	}
	return out, nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
