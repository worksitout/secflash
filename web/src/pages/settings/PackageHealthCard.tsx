// PackageHealthCard (Settings, Advanced, admins only): the switch for the package health lookup.
// On, once a day each dependency's repo is looked up on OpenSSF Scorecard and Inventory's
// Dependencies list gets a Health column; off (as installed), nothing is sent. The header says when
// it last looked up scores and for how many packages.
// Uses: hooks-scan-options, skeletons, ui/card, sonner, lib/utils. Used by: AdvancedTab.
import { toast } from 'sonner'
import { usePackageHealth, useSavePackageHealth } from '@/api/hooks-scan-options'
import { CardSkeleton } from '@/components/skeletons'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { ago, errorText } from '@/lib/utils'

export function PackageHealthCard() {
  const state = usePackageHealth()
  const save = useSavePackageHealth()
  if (state.isLoading) return <CardSkeleton lines={1} />
  if (!state.data)
    return (
      <p className="text-sm text-muted">{errorText(state.error, 'Could not load the setting')}</p>
    )
  const { on, last_at, packages } = state.data
  return (
    <Card>
      <CardHeader>
        <CardTitle>Package health</CardTitle>
        {on && last_at && (
          <span className="text-xs text-muted">
            Last looked up {ago(last_at)} · {packages} package{packages === 1 ? '' : 's'}
          </span>
        )}
      </CardHeader>
      <CardBody className="space-y-4">
        <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
          <input
            type="checkbox"
            className="size-4 accent-brand"
            checked={on}
            disabled={save.isPending}
            onChange={() =>
              save.mutate(!on, {
                onSuccess: (r) =>
                  toast.success(r.on ? 'Package health is on' : 'Package health is off'),
                onError: (e) => toast.error(errorText(e)),
              })
            }
          />
          Look up each dependency's project on OpenSSF Scorecard
        </label>
        <p className="text-sm text-muted">
          Once a day, asks npm and PyPI where each package's code lives, then sends those repo
          addresses to api.securityscorecards.dev. Nothing about your apps goes with them.
        </p>
      </CardBody>
    </Card>
  )
}
