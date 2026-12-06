// ReachBlock: "Alert delivery" on Home. A plain list, one line each for the alert channel, the
// timed test alert (while it is on), automatic security updates, backups, the restore test,
// unopened critical alerts and the site content watch: a state mark, a few words, at most one time
// and a link to where it is fixed (GET /api/home/reach decides all of it, and leaves a link out for
// someone who can't change that place). When every line is fine it is one line, with Show.
// Uses: hooks-reach, Ago, ui/card, lib/utils (dateOnly), lucide-react, react-router.
// Used by: pages/home/HomePage.
import { Circle, CircleAlert, CircleCheck, CircleHelp, Clock, type LucideIcon } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { type ReachLine, useReach } from '@/api/hooks-reach'
import { Ago } from '@/components/Ago'
import { Card } from '@/components/ui/card'
import { dateOnly } from '@/lib/utils'

type State = ReachLine['state']

const MARK: Record<State, { icon: LucideIcon; tone: string; label: string }> = {
  ok: { icon: CircleCheck, tone: 'text-ok', label: 'OK' },
  attention: { icon: CircleAlert, tone: 'text-critical', label: 'Needs attention' },
  waiting: { icon: Clock, tone: 'text-muted', label: 'Waiting' },
  off: { icon: Circle, tone: 'text-muted', label: 'Not set up' },
  unknown: { icon: CircleHelp, tone: 'text-muted', label: 'Not known' },
}

function Row({ line }: { line: ReachLine }) {
  const mark = MARK[line.state]
  const Icon = mark.icon
  return (
    <li className="flex items-center gap-4 border-b border-line px-5 py-3 text-sm last:border-b-0">
      <Icon className={`size-4 shrink-0 ${mark.tone}`} aria-hidden />
      <span className="w-56 shrink-0 font-medium">
        {line.title}
        <span className="sr-only">: {mark.label}.</span>
      </span>
      <span className={line.state === 'attention' ? 'min-w-0 flex-1' : 'min-w-0 flex-1 text-muted'}>
        {line.text}
        {line.at && line.at_style === 'ago' && <Ago iso={line.at} prefix=" " />}
        {line.at && line.at_style === 'date' && (
          <time dateTime={line.at}> {dateOnly(line.at)}</time>
        )}
        {line.note && (line.at ? `. ${line.note}` : ` ${line.note}`)}
      </span>
      {line.href && (
        <Link to={line.href} className="shrink-0 text-xs text-muted">
          {line.state === 'off' ? 'Set up' : 'Open'}
          <span className="sr-only">: {line.title}</span>
        </Link>
      )}
    </li>
  )
}

export function ReachBlock() {
  const { data } = useReach()
  const [open, setOpen] = useState(false)
  if (!data) return null
  if (data.all_ok && !open) {
    return (
      <p className="flex items-center gap-2 text-sm">
        <CircleCheck className="size-4 shrink-0 text-ok" aria-hidden />
        <span>{data.headline}</span>
        <button
          type="button"
          className="text-xs text-muted underline"
          aria-expanded={false}
          onClick={() => setOpen(true)}
        >
          Show
        </button>
      </p>
    )
  }
  return (
    <section aria-labelledby="reach-title">
      <div className="mb-3 flex items-baseline gap-3">
        <h2 id="reach-title" className="text-heading">
          Alert delivery
        </h2>
        {data.all_ok && (
          <button
            type="button"
            className="ml-auto text-xs text-muted underline"
            aria-expanded
            onClick={() => setOpen(false)}
          >
            Hide
          </button>
        )}
      </div>
      <Card>
        <ul aria-label="Alert delivery">
          {data.lines.map((line) => (
            <Row key={line.id} line={line} />
          ))}
        </ul>
      </Card>
    </section>
  )
}
