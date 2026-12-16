import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDown, ChevronRight, ShieldOff, X } from 'lucide-react'
import { projectsApi } from '../api/client'
import type { ProjectCVEIgnore, ProjectOverride } from '../api/types'
import { ECOSYSTEMS } from '../constants/ecosystems'
import { formatDate } from '../utils/format'
import { splitOverrideReason } from '../utils/overrides'
import OverridesTable, { ExpiryCell, type OverrideRowData } from './overrides/OverridesTable'

type Props = { projectId: number }

function ecosystemLabel(eco: string): string {
  return ECOSYSTEMS.find((e) => e.value === eco)?.label ?? eco
}

/** Groups overrides by ecosystem, groups sorted by label, rows by name. */
function groupByEcosystem(rows: ProjectOverride[]): [string, ProjectOverride[]][] {
  const groups = new Map<string, ProjectOverride[]>()
  for (const r of rows) {
    const g = groups.get(r.ecosystem) ?? []
    g.push(r)
    groups.set(r.ecosystem, g)
  }
  for (const g of groups.values()) {
    g.sort((a, b) => a.name.localeCompare(b.name) || (a.version ?? '').localeCompare(b.version ?? ''))
  }
  return [...groups.entries()].sort(([a], [b]) => ecosystemLabel(a).localeCompare(ecosystemLabel(b)))
}

/**
 * ProjectOverridesTab lists every active exception of one project
 * (GET /projects/{id}/exceptions): policy overrides grouped by ecosystem
 * (revocable) and the CVE ignores of its components (read-only, managed on
 * the component page).
 */
export default function ProjectOverridesTab({ projectId }: Props) {
  const qc = useQueryClient()
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const [revoking, setRevoking] = useState<OverrideRowData | null>(null)

  const q = useQuery({
    queryKey: ['project-exceptions', projectId],
    queryFn: () => projectsApi.getExceptions(projectId),
  })

  const revoke = useMutation({
    mutationFn: ({ id, reason }: { id: number; reason: string }) =>
      projectsApi.revokeOverride(projectId, id, reason),
    onSuccess: () => {
      setRevoking(null)
      void qc.invalidateQueries({ queryKey: ['project-exceptions', projectId] })
      void qc.invalidateQueries({ queryKey: ['project-overrides', projectId] })
      void qc.invalidateQueries({ queryKey: ['project-artifacts', projectId] })
      void qc.invalidateQueries({ queryKey: ['overrides'] })
    },
  })

  if (q.isLoading) return <div className="text-sm text-gray-500">Loading overrides…</div>
  if (q.isError || !q.data) return <div className="text-sm text-red-700">Failed to load overrides.</div>

  const overrides = q.data.overrides ?? []
  const ignores = q.data.cve_ignores ?? []
  const groups = groupByEcosystem(overrides)
  const autoAdded = overrides.filter((o) => splitOverrideReason(o.reason).autoAdded).length

  const toggle = (eco: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev)
      if (next.has(eco)) next.delete(eco)
      else next.add(eco)
      return next
    })

  return (
    <div className="space-y-6">
      <section aria-labelledby="project-overrides-heading" className="space-y-3">
        <div className="flex items-baseline gap-3">
          <h2 id="project-overrides-heading" className="text-sm font-semibold text-gray-900">
            Policy overrides
          </h2>
          <span className="text-xs text-gray-500">
            {overrides.length} active
            {autoAdded > 0 && ` · ${autoAdded} auto-added by migration 041`}
          </span>
          <Link
            to={`/overrides?project=${encodeURIComponent(q.data.project_label)}`}
            className="ml-auto text-xs text-blue-600 hover:underline"
          >
            Open in Overrides list
          </Link>
        </div>

        {overrides.length === 0 ? (
          <p className="p-6 rounded-md bg-gray-50 border border-gray-200 text-sm text-gray-600">
            No active policy overrides. Releases and whitelist/blacklist decisions for this project appear here.
          </p>
        ) : (
          groups.map(([eco, rows]) => {
            const open = !collapsed.has(eco)
            const bodyId = `overrides-group-${eco}`
            return (
              <div key={eco} className="bg-white border border-gray-200 rounded-md overflow-hidden" data-testid={`overrides-group-${eco}`}>
                <button
                  type="button"
                  onClick={() => toggle(eco)}
                  aria-expanded={open}
                  aria-controls={bodyId}
                  className="w-full flex items-center gap-2 px-4 py-2 bg-gray-50 text-sm font-medium text-gray-800 hover:bg-gray-100"
                >
                  {open ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                  {ecosystemLabel(eco)}
                  <span className="text-xs font-normal text-gray-500">({rows.length})</span>
                </button>
                {open && (
                  <div id={bodyId} className="overflow-x-auto border-t border-gray-200">
                    <OverridesTable
                      rows={rows}
                      showComponents
                      showExpiry
                      onRevoke={(row) => {
                        revoke.reset()
                        setRevoking(row)
                      }}
                      revoking={revoke.isPending}
                    />
                  </div>
                )}
              </div>
            )
          })
        )}
      </section>

      <CVEIgnoresSection ignores={ignores} />

      {revoking && (
        <RevokeDialog
          row={revoking}
          pending={revoke.isPending}
          failed={revoke.isError}
          onCancel={() => setRevoking(null)}
          onConfirm={(reason) => revoke.mutate({ id: revoking.id, reason })}
        />
      )}
    </div>
  )
}

function CVEIgnoresSection({ ignores }: { ignores: ProjectCVEIgnore[] }) {
  return (
    <section aria-labelledby="project-cve-ignores-heading" className="space-y-3">
      <div className="flex items-baseline gap-3">
        <h2 id="project-cve-ignores-heading" className="text-sm font-semibold text-gray-900 flex items-center gap-1.5">
          <ShieldOff className="w-4 h-4 text-gray-500" /> Ignored CVEs
        </h2>
        <span className="text-xs text-gray-500">
          {ignores.length} active · read-only, managed per component
        </span>
      </div>
      {ignores.length === 0 ? (
        <p className="p-6 rounded-md bg-gray-50 border border-gray-200 text-sm text-gray-600">
          No component of this project ignores a CVE.
        </p>
      ) : (
        <div className="bg-white border border-gray-200 rounded-md overflow-x-auto">
          <table className="w-full text-sm" aria-label="Ignored CVEs">
            <thead className="bg-gray-50 text-gray-500 text-xs uppercase tracking-wider">
              <tr>
                <th className="px-3 py-3 text-left font-medium">CVE</th>
                <th className="px-3 py-3 text-left font-medium">Package</th>
                <th className="px-3 py-3 text-left font-medium">Component</th>
                <th className="px-3 py-3 text-left font-medium">Reason</th>
                <th className="px-3 py-3 text-left font-medium">Created by</th>
                <th className="px-3 py-3 text-left font-medium">Expires</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-200">
              {ignores.map((ig) => (
                <tr key={ig.id} data-testid={`cve-ignore-row-${ig.id}`}>
                  <td className="px-3 py-3 font-mono text-xs whitespace-nowrap">{ig.cve_id}</td>
                  <td className="px-3 py-3 font-mono text-xs">
                    {ig.package_name}
                    {ig.package_version ? (
                      <span className="text-gray-500">@{ig.package_version}</span>
                    ) : (
                      <span className="text-gray-400"> (all versions)</span>
                    )}
                  </td>
                  <td className="px-3 py-3">
                    <Link
                      to={`/vulnerabilities/components/${ig.component_id}`}
                      className="font-mono text-xs text-blue-600 hover:underline"
                    >
                      {ig.component_display_name || ig.component_name}
                    </Link>
                    {!ig.component_enabled && (
                      <span
                        className="ml-1.5 inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium bg-gray-100 text-gray-600 border border-gray-200"
                        title="The component is disabled; its ignore stays on record."
                      >
                        disabled
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-3 text-gray-600 max-w-[18rem]">
                    <div className="truncate" title={ig.reason}>{ig.reason}</div>
                  </td>
                  <td className="px-3 py-3 text-gray-600 max-w-[14rem]">
                    <div className="truncate" title={ig.created_by_email}>{ig.created_by_email || '—'}</div>
                    <div className="text-xs text-gray-400 whitespace-nowrap">{formatDate(ig.created_at)}</div>
                  </td>
                  <td className="px-3 py-3">
                    <ExpiryCell expiresAt={ig.expires_at} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}

function RevokeDialog({
  row,
  pending,
  failed,
  onCancel,
  onConfirm,
}: {
  row: OverrideRowData
  pending: boolean
  failed: boolean
  onCancel: () => void
  onConfirm: (reason: string) => void
}) {
  const [reason, setReason] = useState('')
  return (
    <div
      className="fixed inset-0 z-40 bg-black/40 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="revoke-override-title"
    >
      <form
        className="bg-white rounded-lg shadow-xl max-w-md w-full"
        onSubmit={(e) => {
          e.preventDefault()
          if (reason.trim()) onConfirm(reason.trim())
        }}
      >
        <div className="flex items-start justify-between border-b border-gray-200 px-5 py-3">
          <div>
            <h2 id="revoke-override-title" className="text-base font-semibold text-gray-900">
              Revoke override
            </h2>
            <p className="text-xs text-gray-500 mt-0.5 font-mono">
              {row.ecosystem}/{row.name}
              {row.version ? `@${row.version}` : ' (all versions)'} · {row.kind}
            </p>
          </div>
          <button
            type="button"
            onClick={onCancel}
            disabled={pending}
            className="text-gray-400 hover:text-gray-700 disabled:opacity-50"
            aria-label="Close"
          >
            <X className="w-5 h-5" />
          </button>
        </div>
        <div className="px-5 py-4 space-y-2">
          <label htmlFor="revoke-reason" className="block text-xs font-medium text-gray-700">
            Reason <span className="text-red-600">*</span>
          </label>
          <input
            id="revoke-reason"
            type="text"
            required
            autoFocus
            maxLength={500}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="e.g. no longer needed"
            className="w-full px-3 py-2 text-sm border border-gray-300 rounded focus:border-blue-500 focus:ring-1 focus:ring-blue-500"
          />
          <p className="text-[11px] text-gray-500">Stored in the audit log. The package goes back to the normal policy verdict for this project.</p>
          {failed && (
            <p role="alert" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
              Revoke failed. Try again.
            </p>
          )}
        </div>
        <div className="flex justify-end gap-2 border-t border-gray-200 px-5 py-3">
          <button
            type="button"
            onClick={onCancel}
            disabled={pending}
            className="px-3 py-1.5 text-sm rounded border border-gray-300 bg-white text-gray-700 hover:bg-gray-50 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={pending || !reason.trim()}
            className="px-3 py-1.5 text-sm rounded text-white bg-red-600 hover:bg-red-700 disabled:opacity-50"
          >
            {pending ? 'Revoking…' : 'Revoke'}
          </button>
        </div>
      </form>
    </div>
  )
}
