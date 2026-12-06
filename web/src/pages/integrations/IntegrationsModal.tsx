// The Integrations pop-up, a large directory of every service SecFlash connects to: categories on
// the left, search on top, a card per service; a card opens its detail in the same pop-up (setup
// steps, fields, Test, Clear) with an arrow back to the grid. Opened from the user menu, the Ctrl+K
// bar and any ?integrations / ?integrations=<card id> / ?integrations=<category id> link
// (lib/integrationsLink, lib/integrations CATEGORIES), on top of the page.
// An admin sees what is connected and sets it up; a member sees the cards and steps, read-only.
// Uses: lib/integrationsLink, lib/integrations, hooks-alerts (useSettings), AdminOnly (useIsAdmin),
// ui/dialog, skeletons, Directory, IntegrationDetail. Used by: ShellLayout (mounted once).
import { useState } from 'react'
import { useSettings } from '@/api/hooks-alerts'
import type { SettingsData } from '@/api/types'
import { useIsAdmin } from '@/components/AdminOnly'
import { CardSkeleton } from '@/components/skeletons'
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { INTEGRATIONS, categoryOf } from '@/lib/integrations'
import { useIntegrationsModal } from '@/lib/integrationsLink'
import { errorText } from '@/lib/utils'
import { type Category, Directory, type Show } from './parts/Directory'
import { IntegrationDetail } from './parts/IntegrationDetail'

export function IntegrationsModal() {
  const modal = useIntegrationsModal()
  // While the pop-up fades out the URL no longer names a card: keep showing the last one.
  const [last, setLast] = useState(modal.id)
  if (modal.open && last !== modal.id) setLast(modal.id)
  const id = modal.open ? modal.id : last
  return (
    <Dialog open={modal.open} onOpenChange={(o) => !o && modal.close()}>
      <DialogContent
        hideClose
        aria-describedby={undefined}
        className="flex h-[min(92vh,64rem)] w-[min(70rem,calc(100vw-4rem))] max-w-none flex-col gap-0 overflow-hidden p-0"
      >
        <Body id={id} onOpen={modal.openCard} onBack={modal.back} />
      </DialogContent>
    </Dialog>
  )
}

type Nav = { id: string | null; onOpen: (id: string) => void; onBack: () => void }

function Body(nav: Nav) {
  return useIsAdmin() ? <AdminBody {...nav} /> : <Views settings={null} {...nav} />
}

function AdminBody(nav: Nav) {
  const settings = useSettings()
  if (settings.data) return <Views settings={settings.data} {...nav} />
  return (
    <div className="p-8">
      <DialogTitle>Integrations</DialogTitle>
      <div className="mt-4">
        {settings.isLoading ? (
          <CardSkeleton lines={6} />
        ) : (
          <p className="text-sm text-muted">
            {errorText(settings.error, 'Could not load settings')}
          </p>
        )}
      </div>
    </div>
  )
}

/** The grid or one card. The category, search and connected filter stay while you look at a card
 * and come back.
 * A category in the address (?integrations=channels) opens the grid on it. */
function Views({ settings, id, onOpen, onBack }: Nav & { settings: SettingsData | null }) {
  const asked = categoryOf(id)
  const [category, setCategory] = useState<Category>(asked ?? 'all')
  const [lastAsked, setLastAsked] = useState(asked)
  if (asked !== lastAsked) {
    setLastAsked(asked)
    if (asked) setCategory(asked)
  }
  const [query, setQuery] = useState('')
  const [show, setShow] = useState<Show>('all')
  const [cameFrom, setCameFrom] = useState<string | null>(null)
  const it = INTEGRATIONS.find((x) => x.id === id)
  if (it)
    return (
      <IntegrationDetail
        key={it.id}
        it={it}
        settings={settings}
        onBack={() => {
          setCameFrom(it.id)
          onBack()
        }}
      />
    )
  return (
    <Directory
      settings={settings}
      category={category}
      onCategory={setCategory}
      query={query}
      onQuery={setQuery}
      show={show}
      onShow={setShow}
      onOpen={onOpen}
      focusId={cameFrom}
    />
  )
}
