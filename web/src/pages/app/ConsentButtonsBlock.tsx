// App settings → Scanning → Consent banner buttons (admins only): the CSS selectors of the
// banner's reject and accept buttons, for a banner the page visit's consent check doesn't find by
// itself. Saved through PATCH /api/apps/:id; an empty field clears it.
// Uses: hooks (useUpdateApp), settingsLayout, lib/unsaved, lib/utils, ui/*. Used by: AppSettingsPage.
import { useState } from 'react'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useUpdateApp } from '@/api/hooks'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useUnsaved } from '@/lib/unsaved'
import { errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

export function ConsentButtonsBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const saved = { no: app.consent_reject_selector ?? '', yes: app.consent_accept_selector ?? '' }
  const [no, setNo] = useState(saved.no)
  const [yes, setYes] = useState(saved.yes)
  const dirty = no.trim() !== saved.no || yes.trim() !== saved.yes
  useUnsaved('Consent banner buttons', dirty)
  return (
    <SettingsBlock
      id="consent-buttons"
      title="Consent banner buttons"
      hint="Only needed when the data map says no consent banner was found."
      more={
        <p>
          The page visit clicks the reject button in one fresh browser and the accept button in
          another, then compares what your pages send. It clicks nothing else: a button that submits
          a form or a link that leads to another page is skipped.
        </p>
      }
    >
      <div className="grid grid-cols-2 gap-4">
        <Field label="Reject button" htmlFor="consent-no">
          <Input
            id="consent-no"
            className="font-mono"
            placeholder="#cookie-banner .reject"
            maxLength={300}
            value={no}
            onChange={(e) => setNo(e.target.value)}
          />
        </Field>
        <Field label="Accept button" htmlFor="consent-yes">
          <Input
            id="consent-yes"
            className="font-mono"
            placeholder="#cookie-banner .accept"
            maxLength={300}
            value={yes}
            onChange={(e) => setYes(e.target.value)}
          />
        </Field>
      </div>
      <div>
        <Button
          variant="secondary"
          disabled={update.isPending || !dirty}
          onClick={() =>
            update.mutate(
              { consent_reject_selector: no.trim(), consent_accept_selector: yes.trim() },
              {
                onSuccess: () => toast.success('Consent banner buttons saved'),
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          Save
        </Button>
      </div>
    </SettingsBlock>
  )
}
