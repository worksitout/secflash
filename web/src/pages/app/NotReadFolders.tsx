// The quiet line under an app's Dependencies: folders of the repo with a package.json but no
// lockfile, so their packages are not in the list. Opens to each folder and the packages it
// declares (name and version range as written, dev ones marked). Nothing when there are none.
// Uses: api/hooks-inventory (NotReadFolder), lucide-react, lib/utils. Used by: InventoryDependencies.
import { ChevronDown } from 'lucide-react'
import { useId, useState } from 'react'
import type { NotReadFolder } from '@/api/hooks-inventory'
import { cn } from '@/lib/utils'

export function NotReadFolders({ folders }: { folders: NotReadFolder[] | undefined }) {
  const [open, setOpen] = useState(false)
  const panel = useId()
  if (!folders || folders.length === 0) return null
  const n = folders.length
  return (
    <div className="text-sm">
      <button
        type="button"
        aria-expanded={open}
        aria-controls={panel}
        onClick={() => setOpen(!open)}
        className="flex cursor-pointer items-center gap-2 text-muted hover:text-fg"
      >
        {n} {n === 1 ? 'folder' : 'folders'} not read: no lockfile
        <ChevronDown
          aria-hidden
          className={cn('size-4 transition-transform', open && 'rotate-180')}
        />
      </button>
      {open && (
        <div id={panel} className="mt-3 space-y-3">
          <p className="text-muted">
            Run npm install in the folder and commit the lockfile it writes.
          </p>
          <ul className="space-y-3">
            {folders.map((f) => (
              <li key={f.folder}>
                <div className="font-mono text-table">{f.folder}</div>
                {f.packages.length > 0 && (
                  <p className="mt-1 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-muted">
                    {f.packages.map((p) => (
                      <span key={p.name}>
                        {p.name} {p.wanted}
                        {p.dev ? ' dev' : ''}
                      </span>
                    ))}
                    {f.packages_total > f.packages.length && (
                      <span>and {f.packages_total - f.packages.length} more</span>
                    )}
                  </p>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
