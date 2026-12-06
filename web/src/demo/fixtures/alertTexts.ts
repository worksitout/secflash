// Alerts → Message text in the demo: a few of the alert messages with their default words (the
// full list is the API's, app/services/alert_text_defaults.py), one of them reworded.
// Uses: api/types. Used by: demo/routes.
import type { AlertText, AlertTexts } from '@/api/types'

const APP = 'Harbor Shop'

function text(
  id: string,
  name: string,
  title: string,
  message: string,
  samples: Record<string, string>,
  required: string[],
  own?: { title?: string; message?: string },
): AlertText {
  const [kind, variant = ''] = id.split('.')
  const fill = (t: string) => t.replace(/\{(\w+)\}/g, (_, n: string) => samples[n] ?? '').trim()
  const current = { title: own?.title ?? title, message: own?.message ?? message }
  return {
    id,
    kind,
    variant,
    name,
    title: current.title,
    message: current.message,
    default_title: title,
    default_message: message,
    placeholders: Object.entries(samples).map(([n, sample]) => ({ name: n, sample })),
    required,
    preview_title: fill(current.title),
    preview_message: fill(current.message),
    custom: !!own,
  }
}

export const ALERT_TEXTS: AlertTexts = {
  title_max: 150,
  message_max: 1000,
  groups: [
    {
      id: 'uptime',
      label: 'Uptime',
      messages: [
        text(
          'app_down',
          'App down',
          '{app}: {issue}',
          '{details}',
          { app: APP, issue: 'Site is down', details: 'It did not answer 3 checks in a row.' },
          ['app', 'issue'],
          { title: 'DOWN: {app} ({issue})' },
        ),
        text('app_up', 'App back up', '{app} is back up', '', { app: APP }, ['app']),
        text(
          'server_down',
          'Server down',
          '{server} is down',
          '{host} stopped answering.',
          { server: 'harbor-box', host: '203.0.113.10' },
          ['server'],
        ),
      ],
    },
    {
      id: 'followups',
      label: 'Tests and reminders',
      messages: [
        text('test', 'Test alert', 'Test alert', 'If you can read this, alerts reach you.', {}, []),
        text(
          'repeat',
          'Sent again, not opened',
          'Repeat: {title}',
          'Sent {ago} ago and not opened.',
          { title: `${APP}: 1 new critical issue`, ago: '4 hours' },
          ['title'],
        ),
      ],
    },
  ],
}
