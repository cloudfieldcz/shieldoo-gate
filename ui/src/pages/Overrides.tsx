import { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { overridesApi, projectsApi } from '../api/client'
import ArtifactDetailPanel from '../components/ArtifactDetailPanel'
import OverridesTable, { type OverrideKey, type OverrideRowData } from '../components/overrides/OverridesTable'
import RevokeDialog from '../components/overrides/RevokeDialog'
import { ChevronLeft, ChevronRight, RefreshCw } from 'lucide-react'
import { ECOSYSTEMS } from '../constants/ecosystems'

const PER_PAGE = 20

export default function Overrides() {
  const qc = useQueryClient()
  const [searchParams, setSearchParams] = useSearchParams()
  // ?project=<label> keeps the project filter shareable as a link.
  const project = searchParams.get('project') ?? ''
  const [page, setPage] = useState(1)
  const [activeOnly, setActiveOnly] = useState(true)
  const [ecosystem, setEcosystem] = useState('')
  const [name, setName] = useState('')
  const [debouncedName, setDebouncedName] = useState('')
  const [selectedOverride, setSelectedOverride] = useState<OverrideKey | null>(null)

  // Debounce name search (300ms)
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedName(name), 300)
    return () => clearTimeout(timer)
  }, [name])

  // Reset page when filters change
  useEffect(() => {
    setPage(1)
  }, [ecosystem, debouncedName, activeOnly, project])

  const listQuery = useQuery({
    queryKey: ['overrides', page, activeOnly, ecosystem, debouncedName, project],
    queryFn: () =>
      overridesApi.list(page, PER_PAGE, activeOnly || undefined, ecosystem || undefined, debouncedName || undefined, project || undefined),
    retry: 1,
  })

  // Project registry may be off (404): the filter then offers only "All projects".
  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
    retry: false,
  })
  const projectLabels = (projectsQuery.data ?? []).map((p) => p.label).sort()
  if (project && !projectLabels.includes(project)) projectLabels.unshift(project)

  const setProject = (label: string) => {
    const next = new URLSearchParams(searchParams)
    if (label) next.set('project', label)
    else next.delete('project')
    setSearchParams(next, { replace: true })
  }

  // Revoke asks for confirmation first; a failure stays visible in the dialog.
  const [revoking, setRevoking] = useState<OverrideRowData | null>(null)
  const revokeMutation = useMutation({
    mutationFn: (id: number) => overridesApi.revoke(id),
    onSuccess: () => {
      setRevoking(null)
      void qc.invalidateQueries({ queryKey: ['overrides'] })
    },
  })

  const overrides = listQuery.data?.data ?? []
  const total = listQuery.data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / PER_PAGE))

  return (
    <div className="p-8 space-y-4">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Policy Overrides</h1>
        <p className="text-sm text-gray-500 mt-1">
          Per-project exceptions for blocked artifacts. Each override applies only to its project.
        </p>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <select
          aria-label="Project"
          className="border border-gray-300 rounded-md px-3 py-1.5 text-sm text-gray-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          value={project}
          onChange={(e) => setProject(e.target.value)}
        >
          <option value="">All projects</option>
          {projectLabels.map((label) => (
            <option key={label} value={label}>
              {label}
            </option>
          ))}
        </select>

        <select
          aria-label="Ecosystem"
          className="border border-gray-300 rounded-md px-3 py-1.5 text-sm text-gray-700 focus:outline-none focus:ring-2 focus:ring-blue-500"
          value={ecosystem}
          onChange={(e) => setEcosystem(e.target.value)}
        >
          <option value="">All Ecosystems</option>
          {ECOSYSTEMS.map((eco) => (
            <option key={eco.value} value={eco.value}>
              {eco.label}
            </option>
          ))}
        </select>

        <input
          type="text"
          placeholder="Search name..."
          className="border border-gray-300 rounded-md px-3 py-1.5 text-sm text-gray-700 focus:outline-none focus:ring-2 focus:ring-blue-500 w-48"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />

        <label className="flex items-center gap-2 text-sm text-gray-700">
          <input
            type="checkbox"
            checked={activeOnly}
            onChange={(e) => setActiveOnly(e.target.checked)}
            className="rounded border-gray-300 text-blue-600 focus:ring-blue-500"
          />
          Active only
        </label>
        <span className="text-sm text-gray-500 ml-auto flex items-center gap-2">
          {listQuery.isLoading ? 'Loading...' : `${total} override${total !== 1 ? 's' : ''}`}
          <button
            onClick={() => listQuery.refetch()}
            disabled={listQuery.isFetching}
            className="p-1 rounded-md text-gray-400 hover:text-gray-600 hover:bg-gray-100 disabled:opacity-50 transition-colors"
            title="Refresh"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${listQuery.isFetching ? 'animate-spin' : ''}`} />
          </button>
        </span>
      </div>

      {/* Main content: table + detail panel */}
      <div className={`flex gap-4 ${selectedOverride ? 'items-start' : ''}`}>
        {/* Table */}
        <div className={`bg-white rounded-xl border border-gray-200 shadow-sm overflow-x-auto ${selectedOverride ? 'flex-1 min-w-0' : 'w-full'}`}>
          {listQuery.isError ? (
            <div className="p-8 text-center text-red-500 text-sm">
              Failed to load overrides. Is the API server running?
            </div>
          ) : (
            <OverridesTable
              rows={overrides}
              showProject
              showComponents
              loading={listQuery.isLoading}
              selected={selectedOverride}
              onSelect={setSelectedOverride}
              onRevoke={(o) => {
                revokeMutation.reset()
                setRevoking(o)
              }}
              revoking={revokeMutation.isPending}
            />
          )}

          {/* Pagination */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between px-4 py-3 border-t border-gray-100">
              <button
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page === 1}
                className="flex items-center gap-1 text-sm text-gray-600 disabled:opacity-40 hover:text-blue-600"
              >
                <ChevronLeft className="w-4 h-4" /> Previous
              </button>
              <span className="text-sm text-gray-500">
                Page {page} of {totalPages}
              </span>
              <button
                onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                disabled={page === totalPages}
                className="flex items-center gap-1 text-sm text-gray-600 disabled:opacity-40 hover:text-blue-600"
              >
                Next <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          )}
        </div>

        {revoking && (
          <RevokeDialog
            row={revoking}
            askReason={false}
            pending={revokeMutation.isPending}
            failed={revokeMutation.isError}
            onCancel={() => setRevoking(null)}
            onConfirm={() => revokeMutation.mutate(revoking.id)}
          />
        )}

        {/* Detail panel */}
        {selectedOverride && (
          <ArtifactDetailPanel
            search={selectedOverride}
            onClose={() => setSelectedOverride(null)}
          />
        )}
      </div>
    </div>
  )
}
