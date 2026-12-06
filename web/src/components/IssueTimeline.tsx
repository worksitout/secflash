// IssueTimeline: what happened to an issue, oldest first, with the notes people left in between
// (the person and time on each, newest last) and a box to add one. A note is plain text: it is
// rendered as text, never as HTML, and the author or an admin can delete it.
// Uses: api/hooks (useMe), api/hooks-team, Ago, ui/button, ui/input, sonner, lucide-react,
// lib/utils. Used by: pages/issues/IssuePage.
import { Trash2 } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import type { FindingDetail } from '@/api/types'
import { useMe } from '@/api/hooks'
import { useAddNote, useDeleteNote } from '@/api/hooks-team'
import { Ago } from '@/components/Ago'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/input'
import { dateTime, errorText } from '@/lib/utils'

const EVENT_LABEL: Record<string, string> = {
  first_seen: 'First seen',
  fixed: 'Fixed',
  came_back: 'Came back',
  ignored: 'Ignored',
  unignored: 'Reopened',
  marked_fixed: 'Marked fixed by you',
  marked_expected: 'Marked as expected',
  reopened: 'Reopened',
  snoozed: 'Snoozed',
  woke: 'Open again after a snooze',
  address_changed: "Moved with the app's address (seen before at the old one)",
}

const NOTE_MAX = 1000

export function IssueTimeline({ issue }: { issue: FindingDetail }) {
  const me = useMe()
  const add = useAddNote(issue.id)
  const remove = useDeleteNote(issue.id)
  const [text, setText] = useState('')
  const rows: FindingDetail['timeline'] = issue.timeline.length
    ? issue.timeline
    : [{ kind: 'first_seen', at: issue.first_seen, text: '', user_name: '' }]

  function submit() {
    add.mutate(text.trim(), {
      onSuccess: () => setText(''),
      onError: (e) => toast.error(errorText(e)),
    })
  }

  return (
    <div className="space-y-4">
      <ol className="space-y-2 text-sm">
        {rows.map((e, i) =>
          e.kind === 'note' ? (
            <li key={i} className="flex gap-4">
              <span className="w-28 shrink-0 font-medium">Note</span>
              <div className="min-w-0 flex-1">
                <p className="text-sm break-words whitespace-pre-wrap">{e.text}</p>
                <p className="mt-0.5 text-xs text-muted">
                  {e.user_name || 'A removed user'} · <Ago iso={e.at} /> ·{' '}
                  <span className="font-mono">{dateTime(e.at)}</span>
                </p>
              </div>
              {e.note_id != null && (me.data?.is_admin || (e.user_id != null && e.user_id === me.data?.id)) && (
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label="Delete note"
                  title="Delete note"
                  disabled={remove.isPending}
                  onClick={() =>
                    remove.mutate(e.note_id as number, {
                      onError: (err) => toast.error(errorText(err)),
                    })
                  }
                >
                  <Trash2 />
                </Button>
              )}
            </li>
          ) : (
            <li key={i} className="flex gap-4">
              <span className="w-28 shrink-0 font-medium">{EVENT_LABEL[e.kind] ?? e.kind}</span>
              <span className="text-muted">
                <Ago iso={e.at} />
              </span>
              <span className="font-mono text-xs text-muted">{dateTime(e.at)}</span>
            </li>
          ),
        )}
        {issue.status !== 'fixed' && (
          <li className="flex gap-4">
            <span className="w-28 shrink-0 font-medium">Last checked</span>
            <span className="text-muted">
              <Ago iso={issue.last_seen} />
            </span>
            <span className="font-mono text-xs text-muted">{dateTime(issue.last_seen)}</span>
          </li>
        )}
      </ol>
      <div className="flex items-start gap-2">
        <Textarea
          aria-label="Add a note"
          placeholder="Add a note"
          rows={2}
          maxLength={NOTE_MAX}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <Button variant="secondary" disabled={add.isPending || !text.trim()} onClick={submit}>
          Add note
        </Button>
      </div>
    </div>
  )
}
