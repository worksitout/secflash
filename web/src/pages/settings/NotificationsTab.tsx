// NotificationsTab (Settings → Notifications, admins only): one row per connected channel with its
// rule in a line (apps, kinds, severity, quiet hours, rate limit), what it is holding back, a Test
// button for that one channel and Edit rule (ChannelRuleDialog). With no channel connected it says
// so and links to the Integrations pop-up on its Alert channels category. Then what happens when
// nobody reacts (FollowUpCards), and the weekly digest (DigestCard, only while lib/digest's
// WEEKLY_DIGEST_ON is on). The test alert to every channel, and which alerts are made at all, are
// on the Alerts page.
// Uses: hooks-alerts, lib/channelRules, lib/alertDelivery, ChannelRuleDialog, FollowUpCards,
// DigestCard, lib/digest, AdminOnly, EmptyState, IntegrationsLink, ui/*.
// Used by: SettingsPage.
import { BellOff, Clock, Pencil, Send } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { useAlertRules, useSendTestAlert } from '@/api/hooks-alerts'
import type { AlertRules, ChannelRules } from '@/api/types'
import { AdminOnlyNote, useIsAdmin } from '@/components/AdminOnly'
import { EmptyState } from '@/components/EmptyState'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { CHANNELS_CATEGORY } from '@/lib/integrations'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { deliveryText, waitForDelivery } from '@/lib/alertDelivery'
import { CHANNEL_NAMES, editable, heldText, ruleSummary } from '@/lib/channelRules'
import { WEEKLY_DIGEST_ON } from '@/lib/digest'
import type { AlertChannel } from '@/lib/integrationTypes'
import { dateTime, errorText } from '@/lib/utils'
import { ChannelRuleDialog } from './ChannelRuleDialog'
import { DigestCard } from './DigestCard'
import { FollowUpCards } from './FollowUpCards'
import { Logo } from '@/components/Logo'

export function NotificationsTab() {
  if (!useIsAdmin()) {
    return <AdminOnlyNote>Ask an admin to change which alerts are sent and where.</AdminOnlyNote>
  }
  return <NotificationsLoader />
}

function NotificationsLoader() {
  const rules = useAlertRules()
  if (rules.isLoading) return <CardSkeleton lines={6} />
  if (!rules.data)
    return <p className="text-sm text-muted">{errorText(rules.error, 'Could not load settings')}</p>
  const connected = rules.data.channels
    .filter((c) => c.connected)
    .map((c) => c.channel as AlertChannel)
  return (
    <div className="space-y-6">
      <Channels data={rules.data} />
      {/* With no channel nothing is sent again, so there is nothing to set. */}
      {connected.length > 0 && <FollowUpCards connected={connected} />}
      {WEEKLY_DIGEST_ON && <DigestCard />}
    </div>
  )
}

function Channels({ data }: { data: AlertRules }) {
  const connected = data.channels.filter((c) => c.connected)

  if (connected.length === 0)
    return (
      <EmptyState
        icon={BellOff}
        title="No alert channel is connected"
        text="Alerts are listed on the Alerts page, but nothing is sent anywhere yet. Connect email, ntfy, Telegram or a webhook, then set what each one gets here."
        action={
          <Button asChild variant="secondary">
            <IntegrationsLink id={CHANNELS_CATEGORY}>Connect one in Integrations</IntegrationsLink>
          </Button>
        }
      />
    )
  return (
    <Card>
      <CardHeader>
        <CardTitle>Where alerts go</CardTitle>
      </CardHeader>
      <ul className="divide-y divide-line">
        {connected.map((ch) => (
          <ChannelRow key={ch.channel} channel={ch} data={data} />
        ))}
      </ul>
    </Card>
  )
}

function ChannelRow({ channel, data }: { channel: ChannelRules; data: AlertRules }) {
  const [open, setOpen] = useState(false)
  const name = CHANNEL_NAMES[channel.channel as AlertChannel]
  const held = heldText(channel, dateTime)
  return (
    <li className="flex items-center gap-4 px-5 py-3.5" data-testid={`channel-${channel.channel}`}>
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2.5">
          <Logo name={name} kind="channel" size="sm" />
          <span className="text-body font-medium">{name}</span>
          {channel.rule.is_default && <span className="text-xs text-muted">Default rule</span>}
        </div>
        <p className="mt-0.5 text-sm text-muted">
          {ruleSummary(editable(channel.rule), data.time_zone)}
        </p>
        {held && (
          <p className="mt-1 flex items-center gap-1.5 text-xs text-muted">
            <Clock className="size-3.5 text-info" aria-hidden /> {held}
          </p>
        )}
      </div>
      <ChannelTestButton channel={channel.channel as AlertChannel} />
      <Button variant="secondary" size="sm" onClick={() => setOpen(true)}>
        <Pencil /> Edit rule
      </Button>
      <ChannelRuleDialog channel={channel} data={data} open={open} onOpenChange={setOpen} />
    </li>
  )
}

/** A test alert through this one channel; rules never hold a test back. */
function ChannelTestButton({ channel }: { channel: AlertChannel }) {
  const test = useSendTestAlert()
  return (
    <Button
      variant="ghost"
      size="sm"
      aria-label={`Test ${CHANNEL_NAMES[channel]}`}
      disabled={test.isPending}
      onClick={() =>
        test.mutate(channel, {
          onSuccess: (alert) =>
            toast.promise(
              waitForDelivery(alert.id, channel).then((d) =>
                d ? deliveryText(d) || 'Nothing was sent.' : 'Delivery is still running.',
              ),
              {
                loading: `Sending a test to ${CHANNEL_NAMES[channel]}...`,
                success: (text) => text,
                error: 'Could not read the delivery result',
              },
            ),
          onError: (e) => toast.error(errorText(e)),
        })
      }
    >
      <Send /> Test
    </Button>
  )
}
