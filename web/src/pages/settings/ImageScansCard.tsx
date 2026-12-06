// ImageScansCard (Settings → Advanced, admins only): the switch for deep image scans. On, a code
// scan also reads the libraries, keys and settings inside the base images your Dockerfiles build
// on; off, only their operating system packages. A change applies from the next code scan.
// Uses: hooks-scan-options, skeletons, ui/card, sonner, lib/utils. Used by: AdvancedTab.
import { toast } from 'sonner'
import { useImageScans, useSaveImageScans } from '@/api/hooks-scan-options'
import { CardSkeleton } from '@/components/skeletons'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { errorText } from '@/lib/utils'

export function ImageScansCard() {
  const scans = useImageScans()
  const save = useSaveImageScans()
  if (scans.isLoading) return <CardSkeleton lines={2} />
  if (!scans.data)
    return (
      <p className="text-sm text-muted">{errorText(scans.error, 'Could not load the setting')}</p>
    )
  const on = scans.data.deep
  return (
    <Card>
      <CardHeader>
        <CardTitle>Image scans</CardTitle>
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
                  toast.success(r.deep ? 'Deep image scans are on' : 'Deep image scans are off'),
                onError: (e) => toast.error(errorText(e)),
              })
            }
          />
          Deep image scans
        </label>
        <p className="text-sm text-muted">
          Code scans also read the libraries, keys and settings inside your base images.
        </p>
      </CardBody>
    </Card>
  )
}
