// AssigneePicker: who works an issue. AssigneeMark is the small initials circle after an issue's
// title (the person's name on hover; it takes the room of a tag, so the row stays one line).
// AssigneeSelect is the picker in the issue panel and page: Nobody, then everyone on this install
// by name (never an email). Anyone logged in may assign.
// Uses: api/hooks-team, ui/input, sonner, lib/utils. Used by: IssueRow, IssuePage, IssueBulkActions.
import { toast } from 'sonner'
import { useAssign, usePeople } from '@/api/hooks-team'
import { Select } from '@/components/ui/select'
import { cn, errorText } from '@/lib/utils'

/** "Mia Lopez" -> "ML", "User 3" -> "U3". */
export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean)
  if (words.length === 0) return '?'
  const last = words[words.length - 1]
  const tail = words.length > 1 ? (/^\d+$/.test(last) ? last : last[0]) : ''
  return `${words[0][0]}${tail}`.toUpperCase()
}

export function AssigneeMark({ name, className }: { name: string; className?: string }) {
  return (
    <span
      title={`Assigned to ${name}`}
      aria-label={`Assigned to ${name}`}
      className={cn(
        'inline-flex h-5 min-w-5 shrink-0 items-center justify-center rounded-full border border-line bg-raised px-1 text-[0.625rem] font-medium text-muted',
        className,
      )}
    >
      {initials(name)}
    </span>
  )
}

export function AssigneeSelect({
  issueId,
  assigneeId,
  className,
}: {
  issueId: number
  assigneeId: number | null | undefined
  className?: string
}) {
  const people = usePeople()
  const assign = useAssign(issueId)
  return (
    <Select
      aria-label="Assigned to"
      className={cn('w-48', className)}
      disabled={assign.isPending}
      value={assigneeId ?? ''}
      onValueChange={(v) =>
        assign.mutate(v ? Number(v) : null, {
          onError: (err) => toast.error(errorText(err)),
        })
      }
    >
      <option value="">Nobody</option>
      {people.data?.map((p) => (
        <option key={p.id} value={p.id}>
          {p.name}
        </option>
      ))}
    </Select>
  )
}
