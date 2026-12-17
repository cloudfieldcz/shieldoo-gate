import { useState } from 'react'
import axios from 'axios'
import { Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { artifactsApi, artifactLicensesApi, projectsApi } from '../api/client'
import StatusBadge from './StatusBadge'
import ScanResultCard from './ScanResultCard'
import ReleaseDialog from './ReleaseDialog'
import { OverrideReason, OverrideKindBadge } from './overrides/OverridesTable'
import { X, RefreshCw, ShieldX, ShieldCheck, Trash2, FileText, Info } from 'lucide-react'
import { formatBytes } from '../utils/format'
import { parseQuarantineReason } from '../utils/overrides'
import { isMavenFileId } from '../utils/mavenId'

interface ArtifactDetailByIdProps {
  artifactId: string
  search?: never
  onClose: () => void
}

interface ArtifactDetailBySearchProps {
  artifactId?: never
  search: { ecosystem: string; name: string; version: string }
  onClose: () => void
}

type ArtifactDetailPanelProps = ArtifactDetailByIdProps | ArtifactDetailBySearchProps

/** Turns a failed artifact action into a message for the panel. */
function actionErrorMessage(action: string, e: unknown): string {
  if (axios.isAxiosError(e)) {
    const data = e.response?.data as { error?: string } | undefined
    if (data?.error) return `${action} failed: ${data.error}`
    if (e.response?.status) return `${action} failed (HTTP ${e.response.status}).`
  }
  return `${action} failed. Try again.`
}

export default function ArtifactDetailPanel({ artifactId, search, onClose }: ArtifactDetailPanelProps) {
  const qc = useQueryClient()
  const [showScanHistory, setShowScanHistory] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [releaseOpen, setReleaseOpen] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)

  // When search props are provided, resolve the real artifact ID via list API.
  const searchQuery = useQuery({
    queryKey: ['artifact-search', search?.ecosystem, search?.name, search?.version],
    queryFn: () => artifactsApi.list(1, 1, search!.ecosystem, undefined, search!.name, search!.version),
    enabled: !!search,
    retry: 1,
  })

  const resolvedId = artifactId ?? searchQuery.data?.data?.[0]?.id ?? null

  // Labels for the active overrides' projects. The project registry may be off.
  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
    retry: false,
  })
  const projectLabel = (id: number) =>
    projectsQuery.data?.find((p) => p.id === id)?.label ?? `#${id}`

  const detailQuery = useQuery({
    queryKey: ['artifact-detail', resolvedId],
    queryFn: () => artifactsApi.get(resolvedId!),
    enabled: !!resolvedId,
    retry: 1,
  })

  const rescanMutation = useMutation({
    mutationFn: (id: string) => artifactsApi.rescan(id),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['artifacts'] })
      void qc.invalidateQueries({ queryKey: ['artifact-detail', resolvedId] })
    },
    onError: (e) => setActionError(actionErrorMessage('Rescan', e)),
  })

  const quarantineMutation = useMutation({
    mutationFn: ({ id, scope }: { id: string; scope?: 'file' | 'version' }) =>
      artifactsApi.quarantine(id, scope),
    onMutate: () => setActionError(null),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['artifacts'] })
      void qc.invalidateQueries({ queryKey: ['artifact-detail', resolvedId] })
    },
    onError: (e) => setActionError(actionErrorMessage('Quarantine', e)),
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => artifactsApi.delete(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['artifacts'] })
      setConfirmDelete(false)
      onClose()
    },
  })

  const detail = detailQuery.data
  const status = detail?.status?.status
  const quarantine = parseQuarantineReason(detail?.status?.quarantine_reason)
  const isLoading = (search && searchQuery.isLoading) || (resolvedId && detailQuery.isLoading)
  const isError = (search && searchQuery.isError) || detailQuery.isError
  const noMatch = search && searchQuery.isSuccess && !resolvedId

  if (isLoading) {
    return (
      <div className="w-96 flex-shrink-0 bg-white rounded-xl border border-gray-200 shadow-sm overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-gray-100">
          <h2 className="text-sm font-semibold text-gray-400">Loading...</h2>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-4 text-sm text-gray-400">Loading artifact details...</div>
      </div>
    )
  }

  if (isError || noMatch || (!isLoading && !detail)) {
    const label = artifactId ?? `${search?.ecosystem}/${search?.name}@${search?.version}`
    return (
      <div className="w-96 flex-shrink-0 bg-white rounded-xl border border-gray-200 shadow-sm overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-gray-100">
          <h2 className="text-sm font-semibold text-gray-900 truncate max-w-xs">{label}</h2>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600">
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-4 text-sm text-red-500">
          {noMatch ? 'No matching artifact found.' : 'Failed to load artifact details.'}
        </div>
      </div>
    )
  }

  if (!detail) return null

  return (
    <div className="w-96 flex-shrink-0 bg-white rounded-xl border border-gray-200 shadow-sm overflow-hidden">
      <div className="flex items-center justify-between px-4 py-3 border-b border-gray-100">
        <h2 className="text-sm font-semibold text-gray-900 truncate max-w-xs">
          {detail.name}
        </h2>
        <button onClick={onClose} className="text-gray-400 hover:text-gray-600">
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="p-4 space-y-4 overflow-y-auto max-h-[calc(100vh-16rem)]">
        {/* Metadata */}
        <div className="space-y-2">
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">Ecosystem</span>
            <span className="font-mono text-gray-800">{detail.ecosystem}</span>
          </div>
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">Version</span>
            <span className="font-mono text-gray-800">
              {detail.version === '*' ? <span className="italic text-gray-500">(any version)</span> : detail.version}
            </span>
          </div>
          {detail.id.split(':').length >= 4 && (
            <div className="flex justify-between text-sm">
              <span className="text-gray-500">Filename</span>
              <span className="font-mono text-xs text-gray-600 truncate max-w-[180px]" title={detail.id.split(':').slice(3).join(':')}>
                {detail.id.split(':').slice(3).join(':')}
              </span>
            </div>
          )}
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">Size</span>
            <span className="text-gray-800">{formatBytes(detail.size_bytes)}</span>
          </div>
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">Status</span>
            <StatusBadge status={detail.status.status} />
          </div>
          {status === 'QUARANTINED' && (
            <div className="flex justify-between text-sm">
              <span className="text-gray-500">Quarantine</span>
              {quarantine.soft ? (
                <span
                  className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-amber-50 text-amber-800 border border-amber-200"
                  title="Soft quarantine: a project ALLOW override (Release) lets one project use it"
                >
                  soft
                </span>
              ) : (
                <span
                  className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-red-50 text-red-800 border border-red-200"
                  title="Hard quarantine: blocks every project and cannot be released"
                >
                  hard
                </span>
              )}
            </div>
          )}
          {quarantine.text && (
            <div className="text-sm">
              <span className="text-gray-500">Reason: </span>
              <span className="text-red-700" data-testid="quarantine-reason">{quarantine.text}</span>
            </div>
          )}
          <div className="flex justify-between text-sm">
            <span className="text-gray-500">SHA256</span>
            <span className="font-mono text-xs text-gray-600 truncate max-w-[180px]" title={detail.sha256}>
              {detail.sha256.slice(0, 16)}...
            </span>
          </div>
        </div>

        {/* Active overrides */}
        {detail.active_overrides?.length ? (
          <div className="bg-amber-50 border border-amber-200 rounded-lg p-3">
            <h3 className="text-xs font-semibold text-amber-800 uppercase tracking-wider mb-2">
              Active Override{detail.active_overrides.length > 1 ? 's' : ''}
            </h3>
            {detail.active_overrides.map((o) => (
              <div key={o.id} className="text-sm text-amber-900 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="inline-block bg-amber-100 text-amber-800 text-xs font-medium px-2 py-0.5 rounded">
                      {o.scope === 'package' ? 'All versions' : 'Exact version'}
                    </span>
                    <OverrideKindBadge kind={o.kind} />
                  </span>
                  {o.created_by && (
                    <span className="text-xs text-amber-600">by {o.created_by}</span>
                  )}
                </div>
                {o.project_id != null && (
                  <p className="text-xs text-amber-700">
                    Project:{' '}
                    <Link to={`/projects/${o.project_id}`} className="underline hover:text-amber-900">
                      {projectLabel(o.project_id)}
                    </Link>
                  </p>
                )}
                {o.reason && (
                  <p className="text-xs text-amber-700">
                    <OverrideReason reason={o.reason} />
                  </p>
                )}
                {o.expires_at && (
                  <p className="text-xs text-amber-600">Expires: {new Date(o.expires_at).toLocaleString()}</p>
                )}
              </div>
            ))}
          </div>
        ) : null}

        {/* Action buttons */}
        <div className="flex flex-wrap gap-2 pt-2 border-t border-gray-100">
          <button
            onClick={() => rescanMutation.mutate(resolvedId!)}
            disabled={rescanMutation.isPending}
            className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-gray-300 text-gray-700 hover:bg-gray-50 disabled:opacity-50"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Rescan
          </button>

          {status !== 'QUARANTINED' && (
            <button
              onClick={() => quarantineMutation.mutate({ id: resolvedId! })}
              disabled={quarantineMutation.isPending}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-red-300 text-red-700 hover:bg-red-50 disabled:opacity-50"
            >
              <ShieldX className="w-3.5 h-3.5" />
              Quarantine
            </button>
          )}

          {/* Maven: one artifact per file; this blocks every file of the version. */}
          {isMavenFileId(resolvedId) && (
            <button
              onClick={() => quarantineMutation.mutate({ id: resolvedId!, scope: 'version' })}
              disabled={quarantineMutation.isPending}
              title="Hard quarantine of every file of this Maven version (jar, sources, javadoc, natives)"
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-red-300 text-red-700 hover:bg-red-50 disabled:opacity-50"
            >
              <ShieldX className="w-3.5 h-3.5" />
              Quarantine all files of version
            </button>
          )}

          {status === 'QUARANTINED' &&
            (quarantine.soft ? (
              <button
                onClick={() => setReleaseOpen(true)}
                className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-green-300 text-green-700 hover:bg-green-50 disabled:opacity-50"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Release
              </button>
            ) : (
              // A hard quarantine blocks every project and cannot be released
              // (ADR-023); the server answers 409 hard_quarantine.
              <div className="flex items-start gap-1.5 px-3 py-1.5 text-xs rounded-md border border-red-200 bg-red-50 text-red-900">
                <Info className="w-3.5 h-3.5 mt-0.5 flex-shrink-0" />
                <span>Hard quarantine: blocks every project and cannot be released. Delete the artifact to re-fetch it.</span>
              </div>
            ))}

          {!confirmDelete ? (
            <button
              onClick={() => setConfirmDelete(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-red-300 text-red-700 hover:bg-red-50 ml-auto"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Delete
            </button>
          ) : (
            <div className="flex items-center gap-2 ml-auto">
              <span className="text-xs text-red-600">Confirm?</span>
              <button
                onClick={() => deleteMutation.mutate(resolvedId!)}
                disabled={deleteMutation.isPending}
                className="px-2 py-1 text-xs font-medium rounded-md bg-red-600 text-white hover:bg-red-700 disabled:opacity-50"
              >
                Yes, delete
              </button>
              <button
                onClick={() => setConfirmDelete(false)}
                className="px-2 py-1 text-xs font-medium rounded-md border border-gray-300 text-gray-600 hover:bg-gray-50"
              >
                Cancel
              </button>
            </div>
          )}
        </div>

        {actionError && (
          <p role="alert" data-testid="artifact-action-error" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
            {actionError}
          </p>
        )}

        {releaseOpen && (
          <ReleaseDialog
            artifact={{ id: detail.id, ecosystem: detail.ecosystem, name: detail.name, version: detail.version }}
            usedByProjects={detail.used_by_projects}
            onClose={() => setReleaseOpen(false)}
            onReleased={() => {
              setReleaseOpen(false)
              void qc.invalidateQueries({ queryKey: ['artifacts'] })
              void qc.invalidateQueries({ queryKey: ['artifact-detail', resolvedId] })
              void qc.invalidateQueries({ queryKey: ['overrides'] })
            }}
          />
        )}

        {/* Licenses (from SBOM) */}
        <LicensesSection artifactId={resolvedId!} />

        {/* Scan results */}
        <div className="pt-2 border-t border-gray-100">
          <h3 className="text-xs font-semibold text-gray-700 uppercase tracking-wider mb-3">
            Latest Scans
          </h3>
          {detail.scan_results?.length ? (
            (() => {
              const latestByScanner = new Map<string, typeof detail.scan_results[0]>()
              const olderResults: typeof detail.scan_results = []
              for (const r of detail.scan_results) {
                if (!latestByScanner.has(r.scanner_name)) {
                  latestByScanner.set(r.scanner_name, r)
                } else {
                  olderResults.push(r)
                }
              }
              const latestResults = Array.from(latestByScanner.values())
              return (
                <div className="space-y-3">
                  {latestResults.map((r) => (
                    <ScanResultCard key={r.id} result={r} />
                  ))}
                  {olderResults.length > 0 && (
                    <>
                      <button
                        onClick={() => setShowScanHistory(!showScanHistory)}
                        className="text-xs text-blue-600 hover:text-blue-800 hover:underline"
                      >
                        {showScanHistory
                          ? 'Hide history'
                          : `Show history (${olderResults.length} older scan${olderResults.length > 1 ? 's' : ''})`}
                      </button>
                      {showScanHistory && (
                        <div className="space-y-3">
                          {olderResults.map((r) => (
                            <ScanResultCard key={r.id} result={r} />
                          ))}
                        </div>
                      )}
                    </>
                  )}
                </div>
              )
            })()
          ) : (
            <p className="text-sm text-gray-400">No scan results yet.</p>
          )}
        </div>
      </div>
    </div>
  )
}

function LicensesSection({ artifactId }: { artifactId: string }) {
  const q = useQuery({
    queryKey: ['artifact-licenses', artifactId],
    queryFn: () => artifactLicensesApi.get(artifactId),
    // 404 = no SBOM for this artifact (common for pre-v1.2 rows); don't retry.
    retry: false,
    enabled: !!artifactId,
  })

  // No SBOM row — silently hide the whole section.
  if (q.isError || (q.isSuccess && (!q.data || !q.data.licenses || q.data.licenses.length === 0))) {
    return null
  }
  if (q.isLoading) return null

  const data = q.data!
  return (
    <div className="pt-2 border-t border-gray-100">
      <h3 className="text-xs font-semibold text-gray-700 uppercase tracking-wider mb-3 flex items-center gap-1.5">
        <FileText className="w-3.5 h-3.5" />
        Licenses
        {typeof data.component_count === 'number' && (
          <span className="text-gray-400 font-normal normal-case tracking-normal">
            ({data.component_count} component{data.component_count === 1 ? '' : 's'})
          </span>
        )}
      </h3>
      <div className="flex flex-wrap gap-1.5">
        {data.licenses.map((id) => (
          <span
            key={id}
            className="inline-block px-2 py-0.5 rounded text-xs font-mono bg-blue-50 text-blue-800 border border-blue-200"
            title="SPDX license identifier extracted from the artifact's CycloneDX SBOM"
          >
            {id}
          </span>
        ))}
      </div>
      {data.generator && (
        <p className="text-xs text-gray-400 mt-2">
          Generated by {data.generator}
          {data.generated_at ? ` · ${new Date(data.generated_at).toLocaleString()}` : ''}
        </p>
      )}
    </div>
  )
}
