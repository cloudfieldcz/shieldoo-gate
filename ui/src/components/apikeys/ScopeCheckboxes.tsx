import { ALL_SCOPES } from '../../api/types'
import { SCOPE_LABELS, toggleScope } from './scopes'

type Props = {
  selected: string[]
  onChange: (scopes: string[]) => void
}

/** Checkbox grid of the scopes that can be granted in the UI. */
export default function ScopeCheckboxes({ selected, onChange }: Props) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
      {ALL_SCOPES.map((scope) => {
        const meta = SCOPE_LABELS[scope]
        const checked = selected.includes(scope)
        return (
          <label
            key={scope}
            className={`flex items-start gap-2 px-3 py-2 rounded-lg border text-sm cursor-pointer ${
              checked ? 'border-blue-400 bg-blue-50' : 'border-gray-200 bg-white hover:border-gray-300'
            }`}
          >
            <input
              type="checkbox"
              checked={checked}
              onChange={() => onChange(toggleScope(selected, scope))}
              className="mt-0.5 h-4 w-4 rounded border-gray-300 text-blue-600 focus:ring-blue-500"
            />
            <span className="flex-1 min-w-0 break-words">
              <span className="font-mono text-xs text-gray-700">{scope}</span>
              <span className="block text-xs text-gray-500 mt-0.5">{meta.help}</span>
            </span>
          </label>
        )
      })}
    </div>
  )
}
