// SetupSteps: the Setup steps tab of Monitoring's Overview, so the steps can be seen after the wizard
// is done: each step with its real status and a link to where it's changed. An admin can run the
// wizard again; a member sees the same steps read-only.
// Uses: hooks-monitoring, AdminOnly (useIsAdmin), EmptyState (StateNote), QueryError, skeletons,
// ui/button, ui/card, SetupItems, SetupWizard. Used by: pages/monitoring/OverviewPage.
import { useState } from 'react'
import { useMonitoringSetup } from '@/api/hooks-monitoring'
import { useIsAdmin } from '@/components/AdminOnly'
import { StateNote } from '@/components/EmptyState'
import { QueryError } from '@/components/QueryError'
import { ListSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { SetupItems } from './SetupItems'
import { SetupWizard } from './SetupWizard'

export function SetupSteps() {
  const setup = useMonitoringSetup()
  const admin = useIsAdmin()
  const [wizard, setWizard] = useState(false)
  const steps = setup.data?.steps ?? []
  const done = steps.filter((s) => s.done).length
  if (setup.isLoading) return <ListSkeleton rows={4} />
  if (!setup.data) return <QueryError query={setup} what="monitoring setup" />
  return (
    <>
      <div className="flex items-center gap-3">
        <span className="text-sm text-muted">
          {done} of {steps.length} steps done
        </span>
        {admin && (
          <Button
            variant="secondary"
            size="sm"
            className="ml-auto"
            onClick={() => setWizard(true)}
          >
            Run the wizard again
          </Button>
        )}
      </div>
      {!admin && <StateNote tone="info">Only an admin can change these.</StateNote>}
      {steps.map((s) => (
        <Card key={s.id} role="region" aria-label={s.title}>
          <CardHeader>
            <CardTitle>{s.title}</CardTitle>
            <span className="text-xs text-muted">{s.done ? 'Done' : 'Not done yet'}</span>
          </CardHeader>
          <CardBody>
            <p className="text-sm text-muted">{s.text}</p>
            <SetupItems items={s.items} />
          </CardBody>
        </Card>
      ))}
      {wizard && <SetupWizard open onClose={() => setWizard(false)} />}
    </>
  )
}
