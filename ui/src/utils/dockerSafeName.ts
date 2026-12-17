// Mirror of internal/adapter/docker.MakeSafeName — keeps the UI-derived name in
// sync with the artifact-id slug used as `artifacts.name` in the database. We
// need this to look up cached manifests/tags for a given repository, since
// `artifacts.name` does not store the original `registry/path` form.
// Both schemes are injective (internal/model/docker_name.go): internal (pushed)
// repositories use `_push_` + escape(name) (#414), upstream (pull-through)
// repositories `_pull_` + escape(registry + '/' + path) (#415).
function escapeDockerName(s: string): string {
  let out = ''
  for (const ch of s) {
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

export function makeSafeName(registry: string, imagePath: string): string {
  if (registry === '') return '_push_' + escapeDockerName(imagePath)
  return '_pull_' + escapeDockerName(`${registry}/${imagePath}`)
}
