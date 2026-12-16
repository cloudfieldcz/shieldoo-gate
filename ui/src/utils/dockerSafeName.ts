// Mirror of internal/adapter/docker.MakeSafeName — keeps the UI-derived name in
// sync with the artifact-id slug used as `artifacts.name` in the database. We
// need this to look up cached manifests/tags for a given repository, since
// `artifacts.name` does not store the original `registry/path` form.
// Internal (pushed) repositories use the injective escaping of
// internal/model.DockerInternalSafeName.
export function makeSafeName(registry: string, imagePath: string): string {
  if (registry === '') {
    let out = '_push_'
    for (const ch of imagePath) {
      if (/^[a-z0-9.-]$/.test(ch)) out += ch
      else if (ch === '_') out += '_u'
      else if (ch === '/') out += '_s'
      else if (ch === ':') out += '_c'
      else if (ch === '@') out += '_a'
      else if (/^[A-Z]$/.test(ch)) out += '_x' + ch.toLowerCase()
      else out += '_h' + (ch.codePointAt(0) ?? 0).toString(16).padStart(6, '0')
    }
    return out
  }
  const prefix = registry.replace(/[.:]/g, '_')
  const safePath = imagePath.replace(/\//g, '_')
  return `${prefix}_${safePath}`
}
