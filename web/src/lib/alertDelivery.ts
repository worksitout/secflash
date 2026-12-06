// Alert delivery in words: deliveryText() turns an alert's delivery map into "Email sent, Webhook
// failed"; waitForDelivery() waits for the worker to deliver a test alert and returns what each
// channel did ("sent", "off", "held", "skipped", "muted" or "error: ..."; PagerDuty goes on to
// "resolving" and "resolved" once the alert's issues are closed). Delivery is a queued
// job, so the dashboard polls the alert feed for a few seconds. testOutcome() says what a test to
// one channel did, in a word or two.
// Uses: src/api/client. Used by: Alerts page, SendTestAlertButton, the Integrations pop-up (TestPanel),
// NotificationsTab, hooks-alerts (useTestChannel), ChannelLine.
import { api, call } from '@/api/client'

const CHANNEL_NAMES: Record<string, string> = {
  email: 'Email',
  ntfy: 'ntfy',
  telegram: 'Telegram',
  webhook: 'Webhook',
  slack: 'Slack',
  discord: 'Discord',
  teams: 'Teams',
  matrix: 'Matrix',
  googlechat: 'Google Chat',
  pagerduty: 'PagerDuty',
}

const STATE_WORDS: Record<string, string> = {
  sent: 'sent',
  held: 'held for later',
  skipped: 'skipped by its rule',
  muted: 'not sent (app muted)',
  resolving: 'sent, resolving',
  resolved: 'resolved',
}

/** "Email sent, ntfy held for later, Webhook failed" from the delivery map; channels that are off
 * are left out. Held: quiet hours or the rate limit, sent later in one message. Skipped: the
 * channel's rule doesn't want this alert. */
export function deliveryText(delivery: Record<string, unknown>): string {
  return Object.entries(delivery)
    .filter(([, v]) => v !== 'off')
    .map(([channel, v]) => {
      const name = CHANNEL_NAMES[channel] ?? channel
      return `${name} ${STATE_WORDS[String(v)] ?? 'failed'}`
    })
    .join(', ')
}

/** What a test to one channel did: the state the worker recorded, or null when it hasn't yet. */
export function testOutcome(state: string | null): { ok: boolean; text: string } {
  if (state === null) return { ok: false, text: 'No answer yet' }
  if (state === 'sent') return { ok: true, text: 'Sent' }
  if (state === 'off') return { ok: false, text: 'Not connected' }
  if (state.startsWith('error')) {
    const why = state.replace(/^error:?\s*/, '')
    return { ok: false, text: why ? `Failed: ${why}` : 'Failed' }
  }
  const words = STATE_WORDS[state] ?? state
  return { ok: false, text: words.charAt(0).toUpperCase() + words.slice(1) }
}

export async function waitForDelivery(
  id: number,
  channel?: string,
  tries = 15,
): Promise<Record<string, string> | null> {
  for (let i = 0; i < tries; i++) {
    await new Promise((r) => setTimeout(r, 1000))
    const list = await call(api.GET('/api/alerts', { params: { query: { limit: 10 } } }))
    const delivery = list.find((x) => x.id === id)?.delivery as Record<string, string> | undefined
    if (delivery && (channel ? channel in delivery : Object.keys(delivery).length > 0)) {
      return delivery
    }
  }
  return null
}
