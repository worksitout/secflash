// What a scan could not read, one thin attention strip per sentence (the API writes the
// sentences: core/scan_notes.py). Renders nothing when everything was read.
// Uses: EmptyState (StateNote), lib/utils.
// Used by: pages/app/CodeSection, components/report/Subgroup.
import { StateNote } from '@/components/EmptyState'
import { cn } from '@/lib/utils'

export function ScanNotes({ notes, className }: { notes?: string[] | null; className?: string }) {
  if (!notes?.length) return null
  return (
    <div data-scan-notes className={cn('grid gap-1.5', className)}>
      {notes.map((note) => (
        <StateNote key={note} tone="attention" strip>
          {note}
        </StateNote>
      ))}
    </div>
  )
}
