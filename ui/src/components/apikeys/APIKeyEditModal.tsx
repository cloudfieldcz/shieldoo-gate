import { useEffect, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { X, AlertTriangle } from 'lucide-react'
import { apiKeysApi } from '../../api/client'
import { ALL_SCOPES } from '../../api/types'
import type { APIKey, APIKeyUpdateRequest } from '../../api/types'
import ScopeCheckboxes from './ScopeCheckboxes'
import { parseScopes } from './scopes'

type Props = {
  initialKey: APIKey
  onClose: () => void
  onSaved: () => void
  /** The server refused the edit because the key changed; the list needs a refresh. */
  onConflict: () => void
}

/**
 * Rename an API key or change its scopes. PATCH /api/v1/api-keys/{id}; the token
 * itself does not change.
 *
 * Scopes the UI cannot grant (keys:manage) are shown read-only and stay in the
 * `scopes` state untouched, so saving another scope never strips them.
 *
 * `initialKey` should be a snapshot that was just fetched. It is the baseline of the edit
 * and is fixed at mount together with the form state, so a later prop change can never pair
 * the form with another baseline. After a 409 that baseline is known to be outdated, so
 * saving stays blocked until the dialog is reopened.
 */
export default function APIKeyEditModal({ initialKey, onClose, onSaved, onConflict }: Props) {
  const [apiKey] = useState(initialKey)
  const originalScopes = parseScopes(apiKey.scopes)
  const [name, setName] = useState(apiKey.name)
  const [scopes, setScopes] = useState<string[]>(originalScopes)

  const isSelectable = (scope: string) => (ALL_SCOPES as string[]).includes(scope)
  const apiOnlyScopes = scopes.filter((s) => !isSelectable(s))

  const added = scopes.filter((s) => !originalScopes.includes(s))
  const removed = originalScopes.filter((s) => !scopes.includes(s))

  // Only changed fields are sent: a rename never touches the scopes.
  const trimmedName = name.trim()
  const changes: APIKeyUpdateRequest = {}
  if (trimmedName !== apiKey.name) changes.name = trimmedName
  if (added.length + removed.length > 0) {
    changes.scopes = scopes
    changes.expected_scopes = originalScopes
  }

  const mut = useMutation({
    mutationFn: (body: APIKeyUpdateRequest) => apiKeysApi.update(apiKey.id, body),
    onSuccess: onSaved,
    onError: (e) => {
      if (isConflict(e)) onConflict()
    },
  })
  const conflict = isConflict(mut.error)

  const canSave =
    Object.keys(changes).length > 0 && trimmedName !== '' && scopes.length > 0 && !mut.isPending && !conflict

  const save = () => {
    if (canSave) mut.mutate(changes)
  }

  const clearError = () => {
    if (mut.isError && !conflict) mut.reset()
  }

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !e.isComposing) onClose()
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="edit-api-key-title"
        className="bg-white rounded-xl shadow-2xl max-w-lg w-full mx-4 max-h-[90vh] overflow-auto"
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-gray-200">
          <h3 id="edit-api-key-title" className="text-base font-semibold">Edit API key</h3>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600" aria-label="Close">
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <p className="text-xs text-gray-500">
            Changes apply immediately. The token itself does not change.
          </p>

          <div>
            <label htmlFor="edit-api-key-name" className="block text-xs font-medium text-gray-600 mb-1">Key name</label>
            <input
              id="edit-api-key-name"
              type="text"
              value={name}
              onChange={(e) => { setName(e.target.value); clearError() }}
              onKeyDown={(e) => e.key === 'Enter' && !e.nativeEvent.isComposing && save()}
              maxLength={255}
              autoFocus
              className="w-full px-3 py-2 text-sm border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500"
            />
          </div>

          <div>
            <p className="block text-xs font-medium text-gray-600 mb-2">Scopes</p>
            <ScopeCheckboxes selected={scopes} onChange={(next) => { setScopes(next); clearError() }} />
            {apiOnlyScopes.map((scope) => (
              <p key={scope} className="mt-2 text-xs text-gray-500">
                <span className="font-mono text-gray-700">{scope}</span> (managed via API only)
              </p>
            ))}
          </div>

          {removed.includes('proxy:fetch') && (
            <Notice tone="warning">
              Removing proxy:fetch: clients using this token for package pulls will get 403 immediately.
            </Notice>
          )}
          {added.includes('admin:write') && (
            <Notice tone="warning">
              Adding admin:write: anyone holding this token will be able to change overrides, ignores and artifacts.
            </Notice>
          )}
          {mut.isError && (
            <Notice tone="error">
              {extractError(mut.error)}
              {conflict && <span className="block mt-1">Nothing was saved. Closing this dialog is enough to reload the key.</span>}
            </Notice>
          )}
        </div>

        <div className="flex justify-end gap-2 px-5 py-4 border-t border-gray-200 bg-gray-50">
          <button onClick={onClose} className="px-4 py-2 text-sm text-gray-700 hover:bg-gray-100 rounded-lg">
            Cancel
          </button>
          <button
            onClick={save}
            disabled={!canSave}
            className="px-4 py-2 text-sm font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700 disabled:opacity-50"
          >
            {mut.isPending ? 'Saving…' : 'Save changes'}
          </button>
        </div>
      </div>
    </div>
  )
}

function Notice({ tone, children }: { tone: 'warning' | 'error'; children: React.ReactNode }) {
  const colors =
    tone === 'warning' ? 'text-amber-800 bg-amber-50 border-amber-200' : 'text-red-700 bg-red-50 border-red-200'
  return (
    <div role="alert" className={`flex items-start gap-2 text-sm border rounded-lg p-3 ${colors}`}>
      <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
      <span>{children}</span>
    </div>
  )
}

function isConflict(e: unknown): boolean {
  return (e as { response?: { status?: number } } | null)?.response?.status === 409
}

function extractError(e: unknown): string {
  const data = (e as { response?: { data?: { error?: string; message?: string } } })?.response?.data
  // The scope middleware answers {"error":"forbidden","message":"missing scope …"}.
  return (data?.error === 'forbidden' && data.message) || data?.error || 'Failed to save changes.'
}
