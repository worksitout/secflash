// ChannelLine (Alerts → What to alert on, admins only): "Sent to", then every alert channel as a
// rectangle of its own, four to a row. A connected one has a solid line, the card fill and a
// check; one that is not has a dashed line, no fill, muted words and a cross. The logo and name
// open the Integrations pop-up on that channel's card. A connected channel has Test: the test
// alert goes to that channel only and the rectangle says what the worker did with it. A channel
// whose last send failed carries a warning mark and Remove, which clears its saved address after
// a confirm (the same save the Integrations card's Clear makes; email has several settings, so it
// is edited in Integrations).
// Uses: hooks-alerts (useAlertRules, useTestChannel), lib/channelRules (CHANNEL_NAMES),
// lib/integrations, lib/alertDelivery (testOutcome), pages/integrations/useSave, ConfirmDialog,
// Logo, IntegrationsLink, ui/button. Used by: AlertsPage.
import { Check, CircleAlert, X } from 'lucide-react'
import { useState } from 'react'
import { useAlertRules, useTestChannel } from '@/api/hooks-alerts'
import type { ChannelRules } from '@/api/types'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { Logo } from '@/components/Logo'
import { Button } from '@/components/ui/button'
import { testOutcome } from '@/lib/alertDelivery'
import { CHANNEL_NAMES } from '@/lib/channelRules'
import { INTEGRATIONS } from '@/lib/integrations'
import type { AlertChannel } from '@/lib/integrationTypes'
import { cn, errorText } from '@/lib/utils'
import { useSave } from '@/pages/integrations/useSave'

/** The Integrations card that connects the channel. */
function cardOf(channel: AlertChannel) {
  return INTEGRATIONS.find((it) => it.test.kind === 'alert' && it.test.channel === channel)
}

export function ChannelLine() {
  const rules = useAlertRules()
  if (!rules.data) return null
  return (
    <div role="group" aria-labelledby="sent-to" className="mb-6">
      <h3 id="sent-to" className="mb-2 font-sans text-sm font-normal text-muted">
        Sent to
      </h3>
      <ul className="grid grid-cols-4 gap-3">
        {rules.data.channels.map((ch) => (
          <Channel key={ch.channel} ch={ch} />
        ))}
      </ul>
    </div>
  )
}

function Channel({ ch }: { ch: ChannelRules }) {
  const channel = ch.channel as AlertChannel
  const name = CHANNEL_NAMES[channel]
  const test = useTestChannel()
  const { put, busy } = useSave()
  const [removing, setRemoving] = useState(false)
  const card = cardOf(channel)
  // The one saved setting that connects the channel, when there is exactly one.
  const secretKey = card?.secretKey
  const outcome = test.isError
    ? { ok: false, text: errorText(test.error) }
    : test.data !== undefined
      ? testOutcome(test.data)
      : null
  const said = !test.isPending && outcome ? outcome.text : ''
  const state = !ch.connected ? 'Not connected' : ch.last_error ? 'Send failed' : 'Connected'
  return (
    <li
      data-testid={`sent-${ch.channel}`}
      className={cn(
        'flex min-w-0 flex-col gap-1.5 rounded-lg border border-button-line px-3 py-2.5 text-sm',
        ch.connected ? 'bg-card' : 'border-dashed text-muted',
      )}
    >
      <div className="flex items-center justify-between gap-2">
        <IntegrationsLink
          id={card?.id ?? channel}
          aria-label={name}
          className="-ml-1.5 inline-flex min-w-0 items-center gap-2 rounded-md py-1 pr-2 pl-1.5 font-medium text-inherit no-underline hover:bg-hover hover:text-fg"
        >
          <Logo name={name} kind="channel" size="sm" />
          <span className="truncate">{name}</span>
        </IntegrationsLink>
        {!ch.connected ? (
          <X className="size-4 shrink-0" aria-label="not connected" />
        ) : ch.last_error ? (
          <CircleAlert className="size-4 shrink-0 text-critical" aria-label="last send failed" />
        ) : (
          <Check className="size-4 shrink-0 text-ok" aria-label="connected" />
        )}
      </div>
      <div className="flex min-h-7 items-center gap-1">
        {/* The words repeat the mark above for the eye; a screen reader has the mark's label. */}
        <span className="min-w-0 flex-1 truncate text-xs" title={said || undefined}>
          {!said && (
            <span aria-hidden className="text-muted">
              {state}
            </span>
          )}
          <span aria-live="polite" className={outcome?.ok ? 'text-ok-text' : 'text-critical-text'}>
            {said}
          </span>
        </span>
        {ch.connected && (
          <Button
            variant="ghost"
            size="sm"
            className="h-7 shrink-0 px-2"
            disabled={test.isPending}
            aria-label={`Test ${name}`}
            onClick={() => test.mutate(channel)}
          >
            {test.isPending ? 'Testing...' : 'Test'}
          </Button>
        )}
        {ch.connected && ch.last_error && secretKey && (
          <Button
            variant="ghost"
            size="sm"
            className="h-7 shrink-0 px-2"
            disabled={busy}
            aria-label={`Remove ${name}`}
            onClick={() => setRemoving(true)}
          >
            Remove
          </Button>
        )}
      </div>
      {secretKey && (
        <ConfirmDialog
          open={removing}
          onOpenChange={setRemoving}
          title={`Remove ${name}?`}
          description="Its saved address is removed and alerts stop going there. This cannot be undone."
          confirm="Remove"
          pending={busy}
          onConfirm={() => {
            setRemoving(false)
            void put({ [secretKey]: '' }, `${name} removed`)
          }}
        />
      )}
    </li>
  )
}
