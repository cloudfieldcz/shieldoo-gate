// Helpers for Maven artifact IDs. Keep in sync with model.ParseMavenArtifactID
// (internal/model/maven_id.go).

/**
 * True for a per-file Maven artifact ID,
 * `maven[__<index>]:<groupId>:<artifactId>:<version>:<filename>`. Only these
 * accept a version-scoped quarantine (all files of the version).
 */
export function isMavenFileId(id: string | null | undefined): boolean {
  if (!id) return false
  const parts = id.split(':')
  return (
    parts.length === 5 &&
    (parts[0] === 'maven' || parts[0].startsWith('maven__')) &&
    parts.every((p) => p !== '')
  )
}
