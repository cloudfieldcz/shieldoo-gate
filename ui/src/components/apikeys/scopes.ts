import type { APIKeyScope } from '../../api/types'

export const SCOPE_LABELS: Record<APIKeyScope, { title: string; help: string }> = {
  'proxy:fetch':  { title: 'Proxy fetch',   help: 'Required for Basic-auth proxy traffic (pip/npm/docker/etc).' },
  'scan:upload':  { title: 'Scan upload',   help: 'POST CycloneDX SBOMs to /api/v1/projects/{label}/components/{name}/scans.' },
  'admin:read':   { title: 'Admin read',    help: 'Read-only admin API: artifacts, vulnerabilities, audit log.' },
  'admin:write':  { title: 'Admin write',   help: 'Write admin API: ignores, overrides, deletes, rescan.' },
}

/** Parses the CSV scopes of a key. Empty means legacy proxy:fetch only (model.ScopeList in Go). */
export function parseScopes(csv?: string): string[] {
  return csv ? csv.split(',').map((s) => s.trim()).filter(Boolean) : ['proxy:fetch']
}

/** Adds or removes one scope and leaves every other entry, known or not, in place. */
export function toggleScope(selected: string[], scope: string): string[] {
  return selected.includes(scope) ? selected.filter((s) => s !== scope) : [...selected, scope]
}
