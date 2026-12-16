package model

import "strings"

// mavenEcosystem mirrors scanner.EcosystemMaven (model must not import scanner).
const mavenEcosystem = "maven"

// MavenID is one file of a Maven GAV, as encoded in its artifact ID.
//
// A Maven artifact ID names exactly one repository file:
//
//	<eco>:<groupId>:<artifactId>:<version>:<filename>
//
// where <eco> is "maven" or "maven__<index>" and <filename> is the file name
// as requested (slf4j-api-2.0.13.jar, slf4j-api-2.0.13-sources.jar, ...). The
// filename carries the classifier and extension, so every file of a GAV has
// its own ID, cache key, artifact_status and scan verdict (#411). The
// artifact row's name stays "<groupId>:<artifactId>" and its version the GAV
// version, so overrides (by name and version) cover every file of a version.
//
// Legacy IDs without the filename (<eco>:<groupId>:<artifactId>:<version>,
// written before #411) are not per-file IDs; ParseMavenArtifactID rejects
// them.
type MavenID struct {
	Ecosystem  string
	GroupID    string
	ArtifactID string
	Version    string
	Filename   string
}

// IsMavenEcosystem reports whether eco is the Maven ecosystem, on the default
// index ("maven") or a named one ("maven__<index>").
func IsMavenEcosystem(eco string) bool {
	return eco == mavenEcosystem || strings.HasPrefix(eco, mavenEcosystem+"__")
}

// MavenArtifactID formats the artifact ID of one Maven repository file.
func MavenArtifactID(eco, groupID, artifactID, version, filename string) string {
	return strings.Join([]string{eco, groupID, artifactID, version, filename}, ":")
}

// ParseMavenArtifactID splits a per-file Maven artifact ID. It returns false
// for anything else: other ecosystems, legacy GAV IDs, typosquat placeholders
// or IDs with empty segments.
func ParseMavenArtifactID(id string) (MavenID, bool) {
	parts := strings.Split(id, ":")
	if len(parts) != 5 || !IsMavenEcosystem(parts[0]) {
		return MavenID{}, false
	}
	for _, p := range parts {
		if p == "" {
			return MavenID{}, false
		}
	}
	return MavenID{
		Ecosystem: parts[0], GroupID: parts[1], ArtifactID: parts[2],
		Version: parts[3], Filename: parts[4],
	}, true
}

// String formats the ID (MavenArtifactID).
func (m MavenID) String() string {
	return MavenArtifactID(m.Ecosystem, m.GroupID, m.ArtifactID, m.Version, m.Filename)
}

// GAVID is the version-level ID <eco>:<groupId>:<artifactId>:<version>: the
// legacy (pre-#411) ID shape, and the row a version-scoped manual quarantine
// is written to. A hard quarantine on it blocks every file of the version.
func (m MavenID) GAVID() string {
	return strings.Join([]string{m.Ecosystem, m.GroupID, m.ArtifactID, m.Version}, ":")
}

// Name is the artifact row's name, "<groupId>:<artifactId>".
func (m MavenID) Name() string {
	return m.GroupID + ":" + m.ArtifactID
}

// FileKind is the part of the filename after "<artifactId>-<version>": the
// classifier and extension ("-sources.jar", ".jar"). Files of different
// versions with the same kind are the same kind of file; version-diff only
// compares those. A filename that does not start with "<artifactId>-<version>"
// (timestamped SNAPSHOTs, renamed files) is its own kind.
func (m MavenID) FileKind() string {
	if rest, ok := strings.CutPrefix(m.Filename, m.ArtifactID+"-"+m.Version); ok {
		return rest
	}
	return m.Filename
}
