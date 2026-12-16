import { useEffect, useRef } from 'react'
import { useMutation } from '@tanstack/react-query'
import { AlertTriangle } from 'lucide-react'
import { apiKeysApi } from '../../api/client'
import type { APIKey } from '../../api/types'
import Notice from './Notice'
import ScopeChips from './ScopeChips'
import TokenModal from './TokenModal'
import { extractError, isConflict } from './errors'
import { parseScopes } from './scopes'

type Props = {
  apiKey: APIKey
  /** Closes the dialog. `regenerated` tells whether the key has a new token. */
  onClose: (regenerated: boolean) => void
  /** The server refused because the key changed; the list needs a refresh. */
  onConflict: () => void
}

/**
 * Replaces the token of an API key: asks for confirmation, then shows the new token once.
 * POST /api/v1/api-keys/{id}/regenerate.
 *
 * The old token is dead as soon as the server answers, so nothing here may lose the new
 * one: the dialog cannot be dismissed while the request runs, the token is closed only by
 * its button, and the parent refreshes the list only after that (a 401 on a refetch would
 * navigate to the login page). The token lives only in the mutation result, which
 * gcTime: 0 drops when the dialog unmounts.
 */
export default function APIKeyRegenerateDialog({ apiKey, onClose, onConflict }: Props) {
  // Set synchronously: a second click that arrives before isPending is rendered would
  // replace the token that the first request is about to return.
  const inFlight = useRef(false)
  const mut = useMutation({
    mutationFn: () => apiKeysApi.regenerate(apiKey.id),
    gcTime: 0,
    onError: (e) => {
      inFlight.current = false
      if (isConflict(e)) onConflict()
    },
  })
  const conflict = isConflict(mut.error)
  const regenerate = () => {
    if (inFlight.current) return
    inFlight.current = true
    mut.mutate()
  }
  const dismissible = !mut.isPending && !mut.isSuccess

  useEffect(() => {
    if (!dismissible) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose(false)
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [dismissible, onClose])

  if (mut.data) {
    return (
      <TokenModal
        token={mut.data.token}
        title={`New token for "${mut.data.name}"`}
        lead="The previous token no longer works. Copy the new token now. You will not be able to see it again."
        scopes={mut.data.scopes}
        onClose={() => onClose(true)}
      />
    )
  }

  const scopes = parseScopes(apiKey.scopes)
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="regenerate-token-title"
        className="bg-white rounded-xl shadow-2xl p-6 max-w-md w-full mx-4 space-y-4"
      >
        <div className="flex items-center gap-2 text-amber-600">
          <AlertTriangle className="w-5 h-5" />
          <h3 id="regenerate-token-title" className="text-base font-semibold">Regenerate token</h3>
        </div>
        <p className="text-sm text-gray-600 break-words">
          Regenerate the token for <strong>{apiKey.name}</strong>? A new token is created and the current one stops
          working immediately. Everything that uses the current token will fail until you replace it with the new one.
          The name and scopes stay the same.
        </p>
        <ScopeChips scopes={scopes} />
        {scopes.includes('keys:manage') && (
          <Notice tone="warning">
            This key holds keys:manage: the new token can create, edit and revoke your API keys.
          </Notice>
        )}
        {mut.isError && (
          <Notice tone="error">
            {extractError(mut.error, 'Failed to regenerate the token. If the current token stopped working, regenerate again.')}
            {conflict && <span className="block mt-1">Closing this dialog is enough to reload the key.</span>}
          </Notice>
        )}
        <div className="flex gap-2 justify-end">
          <button
            onClick={() => onClose(false)}
            disabled={!dismissible}
            autoFocus
            className="px-4 py-2 text-sm text-gray-700 hover:bg-gray-100 rounded-lg disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            onClick={regenerate}
            disabled={mut.isPending || conflict}
            className="px-4 py-2 text-sm font-medium text-white bg-amber-600 rounded-lg hover:bg-amber-700 disabled:opacity-50"
          >
            {mut.isPending ? 'Regenerating…' : 'Regenerate token'}
          </button>
        </div>
      </div>
    </div>
  )
}
