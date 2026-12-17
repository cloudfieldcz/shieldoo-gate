import { useState } from 'react'
import { X } from 'lucide-react'
import type { OverrideRowData } from './OverridesTable'

/**
 * RevokeDialog confirms revoking one override. With askReason (the default)
 * a reason is required and passed to onConfirm; without it the dialog only
 * confirms (DELETE /overrides/{id} takes no reason) and onConfirm gets ''.
 */
export default function RevokeDialog({
  row,
  pending,
  failed,
  askReason = true,
  onCancel,
  onConfirm,
}: {
  row: OverrideRowData
  pending: boolean
  failed: boolean
  askReason?: boolean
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
          if (!askReason) onConfirm('')
          else if (reason.trim()) onConfirm(reason.trim())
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
          {askReason ? (
            <>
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
            </>
          ) : (
            <p className="text-sm text-gray-700">
              The package goes back to the normal policy verdict for this project.
            </p>
          )}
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
            disabled={pending || (askReason && !reason.trim())}
            className="px-3 py-1.5 text-sm rounded text-white bg-red-600 hover:bg-red-700 disabled:opacity-50"
          >
            {pending ? 'Revoking…' : 'Revoke'}
          </button>
        </div>
      </form>
    </div>
  )
}
