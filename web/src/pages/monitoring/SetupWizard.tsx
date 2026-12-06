// SetupWizard: the steps of monitoring setup one at a time in a pop-up. It takes nothing itself, so
// no key ever passes through it: each item links to the real place, and that link closes the pop-up.
// Finish and Skip for now both stop it opening by itself. FirstVisitWizard opens it for an admin
// until then; closing it another way only closes it for this visit.
// Uses: hooks-monitoring, AdminOnly (useIsAdmin), ui/button, ui/dialog, sonner, SetupItems,
// lib/utils. Used by: MonitoringLayout, SetupSteps.
import { useState } from 'react'
import { toast } from 'sonner'
import { useFinishMonitoringSetup, useMonitoringSetup } from '@/api/hooks-monitoring'
import { useIsAdmin } from '@/components/AdminOnly'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { errorText } from '@/lib/utils'
import { SetupItems } from './SetupItems'

export function SetupWizard({ open, onClose }: { open: boolean; onClose: () => void }) {
  const setup = useMonitoringSetup()
  const finish = useFinishMonitoringSetup()
  const [index, setIndex] = useState(0)
  const steps = setup.data?.steps ?? []
  const step = steps[index]
  if (!step) return null
  const last = index === steps.length - 1
  const done = () =>
    finish.mutate(true, { onSuccess: onClose, onError: (e) => toast.error(errorText(e)) })
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-xl">
        <p className="text-xs text-muted">
          Set up monitoring, step {index + 1} of {steps.length}
        </p>
        <DialogTitle className="mt-1">{step.title}</DialogTitle>
        <DialogDescription className="mt-1 text-sm text-muted">{step.text}</DialogDescription>
        <div className="mt-3">
          <SetupItems items={step.items} onOpen={onClose} />
        </div>
        <div className="mt-4 flex items-center gap-2">
          <Button variant="ghost" size="sm" disabled={finish.isPending} onClick={done}>
            Skip for now
          </Button>
          <div className="ml-auto flex gap-2">
            {index > 0 && (
              <Button variant="secondary" size="sm" onClick={() => setIndex(index - 1)}>
                Back
              </Button>
            )}
            {last ? (
              <Button size="sm" disabled={finish.isPending} onClick={done}>
                Finish
              </Button>
            ) : (
              <Button size="sm" onClick={() => setIndex(index + 1)}>
                Next
              </Button>
            )}
          </div>
        </div>
      </DialogContent>
    </Dialog>
  )
}

export function FirstVisitWizard() {
  const setup = useMonitoringSetup()
  const admin = useIsAdmin()
  const [closed, setClosed] = useState(false)
  if (!admin || closed || !setup.data || setup.data.finished) return null
  return <SetupWizard open onClose={() => setClosed(true)} />
}
