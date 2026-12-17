import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import axios from 'axios'
import { X } from 'lucide-react'
import { artifactsApi, projectsApi } from '../api/client'
import type { ArtifactProjectUsage } from '../api/types'

interface Props {
  artifact: { id: string; ecosystem: string; name: string; version: string }
  /** Projects that requested the artifact; offered first. */
  usedByProjects?: ArtifactProjectUsage[]
  onClose: () => void
  onReleased: () => void
}

/** Default reason the server stores when the field is empty. */
const DEFAULT_RELEASE_REASON = 'manual release'

/** Turns a release error into a message for the dialog. */
function releaseErrorMessage(e: unknown): string {
  if (axios.isAxiosError(e)) {
    const status = e.response?.status
    const data = e.response?.data as { error?: string; message?: string; next_action?: { hint?: string } } | undefined
    if (status === 409 && data?.error === 'project_deny_override') {
      return (
        'This project has an active deny override for this artifact. A deny override wins over a release, ' +
        'so the artifact would stay blocked. Revoke the deny override in the project first.'
      )
    }
    if (status === 409 && data?.error === 'hard_quarantine') {
      return (
        'This artifact is under a hard quarantine. A hard quarantine blocks every project and cannot be released. ' +
        'Delete the artifact to re-fetch and re-scan it.'
      )
    }
    if (status === 404) return 'The project or the artifact no longer exists. Reload the page.'
    if (status === 503) return 'The artifact status could not be read. Try again.'
    if (data?.error) return `Release failed: ${data.error}`
  }
  return 'Release failed: ' + (e instanceof Error ? e.message : 'unknown error')
}

/**
 * ReleaseDialog releases a soft-quarantined artifact for one project
 * (ADR-023): POST /artifacts/{id}/release creates an ALLOW override for the
 * chosen project; other projects stay blocked.
 */
export default function ReleaseDialog({ artifact, usedByProjects = [], onClose, onReleased }: Props) {
  const [projectId, setProjectId] = useState('')
  const [reason, setReason] = useState('')
  const qc = useQueryClient()

  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: () => projectsApi.list(),
    retry: false,
  })
  const usedIds = new Set(usedByProjects.map((p) => p.id))
  const otherProjects = (projectsQuery.data ?? [])
    .filter((p) => p.enabled && !usedIds.has(p.id))
    .sort((a, b) => a.label.localeCompare(b.label))

  const release = useMutation({
    mutationFn: () =>
      artifactsApi.release(artifact.id, {
        project_id: Number(projectId),
        reason: reason.trim() || DEFAULT_RELEASE_REASON,
      }),
    onSuccess: onReleased,
    onError: (e) => {
      // A 409 hard_quarantine means the status changed since the panel
      // loaded: refresh it so it stops offering Release.
      if (axios.isAxiosError(e) && e.response?.status === 409 && e.response.data?.error === 'hard_quarantine') {
        void qc.invalidateQueries({ queryKey: ['artifact-detail', artifact.id] })
        void qc.invalidateQueries({ queryKey: ['artifacts'] })
      }
    },
  })

  const label = (p: { label: string; display_name: string }) =>
    p.display_name && p.display_name !== p.label ? `${p.label} (${p.display_name})` : p.label

  return (
    <div
      className="fixed inset-0 z-40 bg-black/40 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="release-dialog-title"
    >
      <form
        className="bg-white rounded-lg shadow-xl max-w-lg w-full"
        onSubmit={(e) => {
          e.preventDefault()
          if (projectId) release.mutate()
        }}
      >
        <div className="flex items-start justify-between border-b border-gray-200 px-5 py-3">
          <div>
            <h2 id="release-dialog-title" className="text-base font-semibold text-gray-900">
              Release for a project
            </h2>
            <p className="text-xs text-gray-500 mt-0.5 font-mono">
              {artifact.ecosystem}:{artifact.name}:{artifact.version}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={release.isPending}
            className="text-gray-400 hover:text-gray-700 disabled:opacity-50"
            aria-label="Close"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="px-5 py-4 space-y-4">
          <p className="text-xs text-gray-600">
            Creates an allow override for the chosen project only. The artifact stays quarantined for every other
            project.
          </p>
          <div>
            <label htmlFor="release-project" className="block text-xs font-medium text-gray-700 mb-1">
              Project <span className="text-red-600">*</span>
            </label>
            <select
              id="release-project"
              required
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-gray-300 rounded focus:border-blue-500 focus:ring-1 focus:ring-blue-500"
            >
              <option value="">Select a project…</option>
              {usedByProjects.length > 0 && (
                <optgroup label="Requested this artifact">
                  {usedByProjects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {label(p)}
                    </option>
                  ))}
                </optgroup>
              )}
              {otherProjects.length > 0 && (
                <optgroup label={usedByProjects.length > 0 ? 'Other projects' : 'All projects'}>
                  {otherProjects.map((p) => (
                    <option key={p.id} value={p.id}>
                      {label(p)}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            {projectsQuery.isError && usedByProjects.length === 0 && (
              <p className="text-[11px] text-red-600 mt-1">Failed to load projects.</p>
            )}
          </div>

          <div>
            <label htmlFor="release-reason" className="block text-xs font-medium text-gray-700 mb-1">
              Reason (optional)
            </label>
            <input
              id="release-reason"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={500}
              placeholder={DEFAULT_RELEASE_REASON}
              className="w-full px-3 py-2 text-sm border border-gray-300 rounded focus:border-blue-500 focus:ring-1 focus:ring-blue-500"
            />
            <p className="text-[11px] text-gray-500 mt-1">
              Shown in the Overrides list. Empty stores “{DEFAULT_RELEASE_REASON}”.
            </p>
          </div>

          {release.isError && (
            <p role="alert" className="text-xs text-red-700 bg-red-50 border border-red-200 rounded px-3 py-2">
              {releaseErrorMessage(release.error)}
            </p>
          )}
        </div>

        <div className="flex justify-end gap-2 border-t border-gray-200 px-5 py-3">
          <button
            type="button"
            onClick={onClose}
            disabled={release.isPending}
            className="px-3 py-1.5 text-sm rounded border border-gray-300 bg-white text-gray-700 hover:bg-gray-50 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={release.isPending || !projectId}
            className="px-3 py-1.5 text-sm rounded text-white bg-green-600 hover:bg-green-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-offset-1 focus-visible:ring-green-500 disabled:opacity-50"
          >
            {release.isPending ? 'Releasing…' : 'Release'}
          </button>
        </div>
      </form>
    </div>
  )
}
