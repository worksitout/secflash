// KeepPreviewButton: "Keep 7 more days" on a preview app, shown to admins and to the person who
// made the preview (the API checks the same). Nothing for anyone else.
// Uses: hooks (useMe), hooks-apps (useKeepPreview), lib/previews, ui/button, sonner.
// Used by: AppAccordion (preview rows), pages/app/PreviewsBlock.
import { Clock } from 'lucide-react'
import { toast } from 'sonner'
import { useMe } from '@/api/hooks'
import { useKeepPreview } from '@/api/hooks-apps'
import type { App } from '@/api/types'
import { Button } from '@/components/ui/button'
import { expiresIn, mayKeep } from '@/lib/previews'
import { errorText } from '@/lib/utils'

export function KeepPreviewButton({
  app,
  variant = 'secondary',
}: {
  app: App
  variant?: 'secondary' | 'ghost'
}) {
  const me = useMe().data
  const keep = useKeepPreview()
  if (!mayKeep(app, me)) return null
  return (
    <Button
      variant={variant}
      disabled={keep.isPending}
      onClick={() =>
        keep.mutate(app.id, {
          onSuccess: (a) => toast.success(`${a.name} kept: ${expiresIn(a.expires_at)}`),
          onError: (e) => toast.error(errorText(e)),
        })
      }
    >
      <Clock /> Keep 7 more days
    </Button>
  )
}
