// FirstRunChecklist: the "Get set up" list at the top of Home: the Google key, an alert channel,
// the heartbeat, a first app and a first finished report, each ticked from what is really set up
// (GET /api/home/first-run), with a link to where it is done. A member sees "An admin has to do
// this" on the key and integration steps. Hide keeps it away for you only; it also goes once
// every step is done.
// Uses: hooks-first-run, AdminOnly (useIsAdmin), ui/button, ui/card, lucide-react, react-router.
// Used by: pages/home/HomePage.
import { Circle, CircleCheck, Lock } from 'lucide-react'
import { Link } from 'react-router'
import { type FirstRunStep, useFirstRun, useHideFirstRun } from '@/api/hooks-first-run'
import { useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'

const ACTION: Record<string, string> = {
  google_key: 'Add key',
  alert_channel: 'Connect',
  heartbeat: 'Set up',
  first_app: 'Add app',
  first_report: 'New report',
}

function StepRow({ step, admin }: { step: FirstRunStep; admin: boolean }) {
  const blocked = step.admin_only && !admin
  return (
    <li className="flex items-center gap-4 border-b border-line px-5 py-3 last:border-b-0">
      {step.done ? (
        <CircleCheck className="size-5 shrink-0 text-ok" aria-hidden />
      ) : (
        <Circle className="size-5 shrink-0 text-muted" aria-hidden />
      )}
      <div className="min-w-0 flex-1">
        <div className={step.done ? 'text-sm text-muted line-through' : 'text-sm font-medium'}>
          {step.title}
          <span className="sr-only">{step.done ? ': done' : ': not done yet'}</span>
        </div>
        {!step.done && <p className="text-xs text-muted">{step.text}</p>}
      </div>
      <div className="flex w-48 shrink-0 justify-end">
        {step.done ? (
          <span className="text-xs text-muted">Done</span>
        ) : blocked ? (
          <span className="inline-flex items-center gap-1 text-xs text-muted">
            <Lock className="size-3.5" aria-hidden /> An admin has to do this
          </span>
        ) : (
          <Button asChild variant="secondary" size="sm">
            <Link to={step.href}>{ACTION[step.id] ?? 'Open'}</Link>
          </Button>
        )}
      </div>
    </li>
  )
}

export function FirstRunChecklist() {
  const first = useFirstRun()
  const hide = useHideFirstRun()
  const admin = useIsAdmin()
  const data = first.data
  if (!data || data.hidden || data.all_done) return null
  const done = data.steps.filter((s) => s.done).length
  return (
    <section aria-labelledby="first-run-title">
      <div className="mb-3 flex items-baseline gap-3">
        <h2 id="first-run-title" className="text-lg">
          Get set up
        </h2>
        <span className="text-sm text-muted">
          {done} of {data.steps.length} done
        </span>
        <Button
          variant="ghost"
          size="sm"
          className="ml-auto"
          disabled={hide.isPending}
          onClick={() => hide.mutate(true)}
        >
          Hide
        </Button>
      </div>
      <Card>
        <ol aria-label="Setup steps">
          {data.steps.map((s) => (
            <StepRow key={s.id} step={s} admin={admin} />
          ))}
        </ol>
      </Card>
    </section>
  )
}
