import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { Trash2 } from 'lucide-react'
import { formatDate, truncateSha256 } from '../../utils/format'
import { splitOverrideReason } from '../../utils/overrides'

/**
 * Columns every override list renders. Both PolicyOverride (GET /overrides)
 * and ProjectOverride (GET /projects/{id}/overrides) satisfy it.
 */
export interface OverrideRowData {
  id: number
  project_id: number | null
  /** Shown in the Project column; absent on per-project lists. */
  project_label?: string
  kind: 'allow' | 'deny'
  ecosystem: string
  name: string
  version?: string
  scope: 'version' | 'package'
  reason: string
  created_by: string
  created_at: string
  expires_at?: string | null
  revoked: boolean
  /** Components of the owning project that pull the package in (#392). */
  components?: OverrideComponentRef[]
}

/** Component identity as returned in an override's `components` list. */
export interface OverrideComponentRef {
  id: number
  project_id: number
  project_label: string
  name: string
  display_name?: string
}

export type OverrideKey = { ecosystem: string; name: string; version: string }

interface Props {
  rows: OverrideRowData[]
  /** Show the Project column (the cross-project Overrides page). */
  showProject?: boolean
  /** Show the Components column (components whose SBOM lists the package). */
  showComponents?: boolean
  /** Show the Expires column. */
  showExpiry?: boolean
  /** Text of the empty row. */
  emptyText?: string
  loading?: boolean
  /** Selected package (highlighted); clicking a versioned package calls onSelect. */
  selected?: OverrideKey | null
  onSelect?: (key: OverrideKey | null) => void
  onRevoke?: (row: OverrideRowData) => void
  revoking?: boolean
}

const TH = 'px-3 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider'

function scopeLabel(scope: string) {
  return scope === 'package' ? 'All versions' : 'Exact version'
}

/** Reason text without the migration 041 marker, plus an "auto-added" badge. */
export function OverrideReason({ reason }: { reason: string }) {
  const { text, autoAdded } = splitOverrideReason(reason)
  return (
    <span className="inline-flex items-center gap-1.5 min-w-0 max-w-full">
      <span className="truncate" title={text}>{text || '—'}</span>
      {autoAdded && <AutoAddedBadge />}
    </span>
  )
}

export function AutoAddedBadge() {
  return (
    <span
      className="flex-shrink-0 inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium bg-violet-50 text-violet-700 border border-violet-200"
      title="Copied into this project by migration 041 when overrides became per project. Revoke it if the project does not need it."
    >
      auto-added
    </span>
  )
}

export function OverrideKindBadge({ kind }: { kind: 'allow' | 'deny' }) {
  return kind === 'deny' ? (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium bg-red-50 text-red-700 border border-red-200">
      deny
    </span>
  ) : (
    <span className="inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium bg-green-50 text-green-700 border border-green-200">
      allow
    </span>
  )
}

// One override can be pulled in by many components; cap the chips.
const MAX_VISIBLE_COMPONENTS = 3

/**
 * Components of the owning project whose latest SBOM lists the overridden
 * package. Informational only: the override applies to the whole project.
 */
export function ComponentsCell({ components }: { components?: OverrideComponentRef[] }) {
  const list = components ?? []
  if (list.length === 0) {
    return (
      <span className="text-xs text-gray-300" title="No component SBOM of this project lists the package (or the project has no vulnerability scan).">
        —
      </span>
    )
  }
  const label = (c: OverrideComponentRef) => c.display_name || c.name
  return (
    <div className="flex flex-wrap gap-1 items-center" data-testid="override-components">
      {list.slice(0, MAX_VISIBLE_COMPONENTS).map((c) => (
        <Link
          key={c.id}
          to={`/vulnerabilities/components/${c.id}`}
          className="inline-block max-w-[10rem] truncate px-1.5 py-0.5 rounded text-xs font-mono bg-violet-50 text-violet-700 border border-violet-200 hover:bg-violet-100"
          title={`${c.project_label}/${c.name}`}
        >
          {label(c)}
        </Link>
      ))}
      {list.length > MAX_VISIBLE_COMPONENTS && (
        <span
          className="inline-block px-1.5 py-0.5 rounded text-xs font-mono bg-gray-100 text-gray-600 border border-gray-200 cursor-help"
          title={list.slice(MAX_VISIBLE_COMPONENTS).map(label).join(', ')}
        >
          +{list.length - MAX_VISIBLE_COMPONENTS}
        </span>
      )}
    </div>
  )
}

/** True when expiresAt is set and already past. */
function isExpired(expiresAt?: string | null): boolean {
  return !!expiresAt && new Date(expiresAt).getTime() < Date.now()
}

/** Expiry date, flagged when already past. */
export function ExpiryCell({ expiresAt }: { expiresAt?: string | null }) {
  if (!expiresAt) return <span className="text-xs text-gray-400">never</span>
  const expired = isExpired(expiresAt)
  return (
    <span className={`text-xs whitespace-nowrap ${expired ? 'text-red-600 font-medium' : 'text-gray-600'}`}>
      {formatDate(expiresAt)}
      {expired && ' (expired)'}
    </span>
  )
}

function ProjectCell({ row }: { row: OverrideRowData }) {
  if (row.project_id == null) {
    return <span className="text-gray-400 italic" title="Legacy global row: never matches (ADR-023)">global (legacy)</span>
  }
  return (
    <Link to={`/projects/${row.project_id}`} className="text-blue-600 hover:text-blue-800 hover:underline font-mono">
      {row.project_label || `#${row.project_id}`}
    </Link>
  )
}

/**
 * OverridesTable renders a list of policy overrides. The Overrides page shows
 * it with the Project column; a per-project view can reuse it without.
 */
export default function OverridesTable({
  rows,
  showProject = false,
  showComponents = false,
  showExpiry = false,
  emptyText = 'No overrides found.',
  loading = false,
  selected,
  onSelect,
  onRevoke,
  revoking = false,
}: Props) {
  const columns = 5 + (showProject ? 1 : 0) + (showComponents ? 1 : 0) + (showExpiry ? 1 : 0)
  return (
    <table className="w-full divide-y divide-gray-200" aria-label="Policy overrides">
      <thead className="bg-gray-50">
        <tr>
          <th className={TH}>Package / scope</th>
          {showProject && <th className={TH}>Project</th>}
          {showComponents && <th className={TH}>Components</th>}
          <th className={TH}>Reason</th>
          <th className={TH}>Created by</th>
          {showExpiry && <th className={TH}>Expires</th>}
          <th className={TH}>Status</th>
          <th className={`${TH} text-right`}>Actions</th>
        </tr>
      </thead>
      <tbody className="divide-y divide-gray-200">
        {rows.map((o) => {
          const version = o.version ?? ''
          const canSelect = !!version && !!onSelect
          const isSelected =
            selected?.ecosystem === o.ecosystem && selected?.name === o.name && selected?.version === version
          let pkg: ReactNode
          if (canSelect) {
            pkg = (
              <button
                onClick={() => onSelect!(isSelected ? null : { ecosystem: o.ecosystem, name: o.name, version })}
                title={`${o.ecosystem}/${o.name}@${version}`}
                className={`font-mono text-left hover:underline truncate block max-w-full ${
                  isSelected ? 'text-blue-800 font-semibold' : 'text-blue-600 hover:text-blue-800'
                }`}
              >
                {o.ecosystem}/{o.name}
                <span className="text-blue-500 ml-1">@{truncateSha256(version)}</span>
              </button>
            )
          } else {
            pkg = (
              <span className="font-mono text-gray-700 truncate block" title={`${o.ecosystem}/${o.name}${version ? '@' + version : ''}`}>
                {o.ecosystem}/{o.name}
                {version && <span className="text-gray-500 ml-1">@{truncateSha256(version)}</span>}
              </span>
            )
          }
          return (
            <tr key={o.id} className="hover:bg-gray-50" data-testid={`override-row-${o.id}`}>
              <td className="px-3 py-3 text-sm">
                <div className="max-w-[18rem] truncate">{pkg}</div>
                <div className="mt-0.5 flex items-center gap-1.5 text-xs text-gray-500">
                  {scopeLabel(o.scope)}
                  <OverrideKindBadge kind={o.kind} />
                </div>
              </td>
              {showProject && (
                <td className="px-3 py-3 text-sm whitespace-nowrap">
                  <ProjectCell row={o} />
                </td>
              )}
              {showComponents && (
                <td className="px-3 py-3 text-sm">
                  <ComponentsCell components={o.components} />
                </td>
              )}
              <td className="px-3 py-3 text-sm text-gray-600 min-w-[10rem] max-w-[16rem]">
                <OverrideReason reason={o.reason} />
              </td>
              <td className="px-3 py-3 text-sm text-gray-600 max-w-[14rem]">
                <div className="truncate" title={o.created_by}>{o.created_by || '—'}</div>
                <div className="text-xs text-gray-400 whitespace-nowrap">{formatDate(o.created_at)}</div>
              </td>
              {showExpiry && (
                <td className="px-3 py-3">
                  <ExpiryCell expiresAt={o.expires_at} />
                </td>
              )}
              <td className="px-3 py-3 text-sm">
                {o.revoked ? (
                  <span className="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium bg-gray-100 text-gray-600">
                    Revoked
                  </span>
                ) : isExpired(o.expires_at) ? (
                  <span className="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium bg-gray-100 text-gray-600" title="Past expires_at: no longer applied">
                    Expired
                  </span>
                ) : (
                  <span className="inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium bg-green-100 text-green-700">
                    Active
                  </span>
                )}
              </td>
              <td className="px-3 py-3 text-right">
                {!o.revoked && onRevoke && (
                  <button
                    onClick={() => onRevoke(o)}
                    disabled={revoking}
                    className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium rounded border border-red-200 text-red-600 hover:bg-red-50 disabled:opacity-50"
                    title="Revoke this override"
                  >
                    <Trash2 className="w-3 h-3" />
                    Revoke
                  </button>
                )}
              </td>
            </tr>
          )
        })}
        {rows.length === 0 && !loading && (
          <tr>
            <td colSpan={columns} className="px-4 py-8 text-center text-sm text-gray-400">
              {emptyText}
            </td>
          </tr>
        )}
      </tbody>
    </table>
  )
}
