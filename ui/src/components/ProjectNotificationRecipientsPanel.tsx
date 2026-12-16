import { useState, type FormEvent } from 'react'
import axios from 'axios'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bell, Plus, X } from 'lucide-react'
import { notificationsApi } from '../api/notifications'

type Props = { projectId: number }

function errorMessage(e: unknown): string {
  if (axios.isAxiosError(e)) {
    const data = e.response?.data as { error?: string } | undefined
    if (data?.error) return data.error
  }
  return e instanceof Error ? e.message : 'unknown error'
}

/**
 * ProjectNotificationRecipientsPanel edits who gets e-mailed about new CRITICAL
 * vulnerabilities in this project. Every add/remove saves the whole list (PUT);
 * the server validates and normalizes the addresses.
 */
export default function ProjectNotificationRecipientsPanel({ projectId }: Props) {
  const qc = useQueryClient()
  const [draft, setDraft] = useState('')
  const queryKey = ['project-notification-recipients', projectId]

  const q = useQuery({
    queryKey,
    queryFn: () => notificationsApi.getRecipients(projectId),
  })

  const save = useMutation({
    mutationFn: (recipients: string[]) => notificationsApi.putRecipients(projectId, recipients),
    onSuccess: (view) => {
      qc.setQueryData(queryKey, view)
      setDraft('')
    },
  })

  const recipients = q.data?.recipients ?? []

  const onAdd = (e: FormEvent) => {
    e.preventDefault()
    const addr = draft.trim()
    if (!addr) return
    save.mutate([...recipients, addr])
  }

  return (
    <section
      className="mb-4 rounded-lg border border-gray-200 bg-white"
      aria-labelledby="notification-recipients-heading"
    >
      <header className="flex items-center gap-2 px-4 py-3 border-b border-gray-200">
        <Bell className="w-4 h-4 text-gray-500" />
        <h3 id="notification-recipients-heading" className="text-sm font-medium text-gray-800">
          E-mail notifications
        </h3>
        <span className="ml-2 text-xs text-gray-500">
          {recipients.length} recipient{recipients.length === 1 ? '' : 's'}
        </span>
      </header>
      <div className="px-4 py-3 space-y-3">
        <p className="text-xs text-gray-600">
          When the scheduled rescan finds a new CRITICAL vulnerability in a component of this
          project, these addresses get one e-mail per rescan cycle. Ignored CVEs are not sent.
        </p>
        {q.data && !q.data.delivery_enabled && (
          <p className="text-xs rounded-md bg-amber-50 border border-amber-200 text-amber-800 px-3 py-2">
            Delivery is turned off in the gate configuration (
            <code>vuln_scan.notifications.enabled</code>). The list is saved, but nothing is sent.
          </p>
        )}
        {q.isLoading ? (
          <p className="text-xs text-gray-500">Loading…</p>
        ) : q.isError ? (
          <p className="text-xs text-red-700">Failed to load recipients.</p>
        ) : (
          <>
            {recipients.length === 0 ? (
              <p className="text-xs text-gray-500">No recipients. Nobody is notified.</p>
            ) : (
              <ul className="flex flex-wrap gap-2" aria-label="Notification recipients">
                {recipients.map((r) => (
                  <li
                    key={r}
                    className="inline-flex items-center gap-1 rounded-full bg-gray-100 border border-gray-200 pl-3 pr-1 py-0.5 text-xs font-mono text-gray-800"
                  >
                    {r}
                    <button
                      type="button"
                      aria-label={`Remove ${r}`}
                      title={`Remove ${r}`}
                      disabled={save.isPending}
                      onClick={() => save.mutate(recipients.filter((x) => x !== r))}
                      className="p-0.5 rounded-full text-gray-500 hover:text-red-700 hover:bg-red-50 disabled:opacity-50"
                    >
                      <X className="w-3 h-3" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <form onSubmit={onAdd} className="flex items-center gap-2">
              <input
                type="email"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                placeholder="team@example.com"
                aria-label="Recipient e-mail address"
                className="w-72 px-2 py-1 text-sm border border-gray-300 rounded-md focus:outline-none focus:ring-1 focus:ring-blue-500"
              />
              <button
                type="submit"
                disabled={save.isPending || draft.trim() === ''}
                className="inline-flex items-center gap-1 px-3 py-1 text-sm rounded-md bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50"
              >
                <Plus className="w-4 h-4" /> Add
              </button>
            </form>
            {save.isError && (
              <p role="alert" className="text-xs text-red-700">
                Could not save recipients: {errorMessage(save.error)}
              </p>
            )}
          </>
        )}
      </div>
    </section>
  )
}
