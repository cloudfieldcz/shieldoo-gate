import { useState } from 'react'
import { AlertTriangle, Check, Copy } from 'lucide-react'
import ScopeChips from './ScopeChips'

type Props = {
  token: string
  onClose: () => void
  title?: string
  lead?: string
  scopes?: string[]
}

/** Shows a new token once. It closes only through its button, so the token is not lost by accident. */
export default function TokenModal({
  token,
  onClose,
  title = 'Save Your API Key',
  lead = 'Make sure you have copied the token. You will not be able to see it again.',
  scopes,
}: Props) {
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    await navigator.clipboard.writeText(token)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="token-modal-title"
        className="bg-white rounded-xl shadow-2xl p-6 max-w-lg w-full mx-4 space-y-4"
      >
        <div className="flex items-center gap-2 text-amber-600">
          <AlertTriangle className="w-5 h-5 flex-shrink-0" />
          <h3 id="token-modal-title" className="text-base font-semibold min-w-0 break-words">{title}</h3>
        </div>
        <p className="text-sm text-gray-600">
          {lead}
        </p>
        {scopes && <ScopeChips scopes={scopes} />}
        <div className="flex items-center gap-2 bg-gray-50 border border-gray-200 rounded-lg px-3 py-2">
          <code className="flex-1 text-sm font-mono text-gray-900 break-all select-all">{token}</code>
          <button
            onClick={handleCopy}
            className="flex-shrink-0 p-1.5 text-gray-500 hover:text-blue-600 rounded"
            title="Copy to clipboard"
          >
            {copied ? <Check className="w-4 h-4 text-green-600" /> : <Copy className="w-4 h-4" />}
          </button>
        </div>
        <div className="text-xs text-gray-600 bg-blue-50 border border-blue-200 rounded-lg p-3 space-y-1">
          <p className="font-medium text-gray-900">How to use:</p>
          <p>
            HTTP Basic Auth — <code className="px-1 bg-white border rounded">PROJECT</code> in the username field, the token in the password field.
          </p>
          <p>
            <strong>What to put in <code className="px-1 bg-white border rounded">PROJECT</code>:</strong> any label from <code className="px-1 bg-white border rounded">[a-z0-9][a-z0-9_-]{'{0,63}'}</code> (your team, service, or pipeline name). Shieldoo Gate uses it to segment audit events and per-project artifact usage. If you don't need segmentation, use <code className="px-1 bg-white border rounded">default</code>. Full examples are in the <em>Usage</em> section below.
          </p>
        </div>
        <button
          onClick={onClose}
          className="w-full px-4 py-2 text-sm font-medium text-white bg-blue-600 rounded-lg hover:bg-blue-700"
        >
          I have copied this token
        </button>
      </div>
    </div>
  )
}
