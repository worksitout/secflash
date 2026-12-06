// KeyChecksCard (Settings → Advanced, admins only): the switch for key checks. On, a code scan
// sends each key it finds to the service that issued it and the finding says whether the key
// still works; off (as installed), no key leaves the server. A change applies from the next scan.
// Uses: hooks-scan-options, skeletons, ui/card, sonner, lib/utils. Used by: AdvancedTab.
import { toast } from 'sonner'
import { useKeyChecks, useSaveKeyChecks } from '@/api/hooks-scan-options'
import { CardSkeleton } from '@/components/skeletons'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { errorText } from '@/lib/utils'

export function KeyChecksCard() {
  const checks = useKeyChecks()
  const save = useSaveKeyChecks()
  if (checks.isLoading) return <CardSkeleton lines={1} />
  if (!checks.data)
    return (
      <p className="text-sm text-muted">{errorText(checks.error, 'Could not load the setting')}</p>
    )
  const on = checks.data.live
  return (
    <Card>
      <CardHeader>
        <CardTitle>Leaked keys</CardTitle>
      </CardHeader>
      <CardBody>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
          <input
            type="checkbox"
            className="size-4 accent-brand"
            checked={on}
            disabled={save.isPending}
            onChange={() =>
              save.mutate(!on, {
                onSuccess: (r) =>
                  toast.success(r.live ? 'Key checks are on' : 'Key checks are off'),
                onError: (e) => toast.error(errorText(e)),
              })
            }
          />
          Send found keys to the service that issued them, to see if they still work
        </label>
      </CardBody>
    </Card>
  )
}
