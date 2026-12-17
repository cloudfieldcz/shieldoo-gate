// Helpers for override and quarantine reason strings written by the server.

/**
 * Suffix migration 041 appends to the reason of every override it copied into
 * a project. Keep in sync with api.AutoAddedOverrideReasonMarker
 * (internal/api/project_overrides.go).
 */
export const AUTO_ADDED_OVERRIDE_MARKER = ' (auto-added to this project by migration 041)'

/** Splits an override reason into the original text and the auto-added flag. */
export function splitOverrideReason(reason: string | undefined): { text: string; autoAdded: boolean } {
  const r = reason ?? ''
  if (r.endsWith(AUTO_ADDED_OVERRIDE_MARKER)) {
    return { text: r.slice(0, -AUTO_ADDED_OVERRIDE_MARKER.length), autoAdded: true }
  }
  return { text: r, autoAdded: false }
}

/**
 * Prefix of a soft quarantine reason. Keep in sync with
 * model.SoftQuarantinePrefix (internal/model/quarantine.go). Every other
 * reason, including an empty one, is a hard quarantine (ADR-023).
 */
export const SOFT_QUARANTINE_PREFIX = 'soft quarantine: '

/**
 * Classifies a quarantine reason. `text` is the reason without the soft
 * marker, for display; the class is shown as a badge instead.
 */
export function parseQuarantineReason(reason: string | undefined): { soft: boolean; text: string } {
  const r = reason ?? ''
  if (r.startsWith(SOFT_QUARANTINE_PREFIX)) {
    return { soft: true, text: r.slice(SOFT_QUARANTINE_PREFIX.length) }
  }
  return { soft: false, text: r }
}
