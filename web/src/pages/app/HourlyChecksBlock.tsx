// App settings → General → Hourly checks (admins only): the per-app switch for the hourly look that
// compares the app's DNS, certificate, security headers and scripts with the last one. It saves at
// once through PATCH /api/apps/:id. Off says plainly that nothing notices a change, and a paused or
// pending app says nothing runs.
// Uses: react-router, sonner, hooks (useUpdateApp), ui/button, lib/utils, settingsLayout.
// Used by: AppSettingsPage.
import { Link } from 'react-router'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useUpdateApp } from '@/api/hooks'
import { Button } from '@/components/ui/button'
import { errorText } from '@/lib/utils'
import { SettingsBlock } from './settingsLayout'

function stateText(app: App) {
  if (!app.drift_checks) return 'Off: nothing notices a change between reports.'
  if (app.status !== 'active') return `On, but nothing runs while the app is ${app.status}.`
  return (
    <>
      On. The timing is under <Link to="/monitoring/schedules">Schedules</Link>.
    </>
  )
}

export function HourlyChecksBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const on = app.drift_checks
  return (
    <SettingsBlock
      id="hourly-checks"
      title="Hourly checks"
      hint="Compares this app’s DNS, certificate, security headers and scripts with the last look."
    >
      <div className="flex items-center justify-between gap-4">
        <p className="text-sm">{stateText(app)}</p>
        <Button
          variant="secondary"
          disabled={update.isPending}
          onClick={() =>
            update.mutate(
              { drift_checks: !on },
              {
                onSuccess: () => toast.success(`Hourly checks turned ${on ? 'off' : 'on'}`),
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          {on ? 'Turn off' : 'Turn on'}
        </Button>
      </div>
    </SettingsBlock>
  )
}
