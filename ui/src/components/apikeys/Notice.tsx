import { AlertTriangle } from 'lucide-react'

export default function Notice({ tone, children }: { tone: 'warning' | 'error'; children: React.ReactNode }) {
  const colors =
    tone === 'warning' ? 'text-amber-800 bg-amber-50 border-amber-200' : 'text-red-700 bg-red-50 border-red-200'
  return (
    <div role="alert" className={`flex items-start gap-2 text-sm border rounded-lg p-3 ${colors}`}>
      <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
      <span>{children}</span>
    </div>
  )
}
