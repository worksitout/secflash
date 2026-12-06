// App settings → General → Alerts (admins only): mute this app's alerts, for a noisy staging app.
// Off, until turned off, for 1 day or 1 week, or until a picked date and time; and whether App
// down (and back up) is muted too (off by default, so a muted app still says when it goes down).
// Muted alerts still show in Alerts; no channel gets them. Saves through PATCH /api/apps/:id
// (app.services.alert_mute on the api).
// Uses: hooks (useUpdateApp), lib/unsaved, lib/utils, settingsLayout, ui/*. Used by:
// AppSettingsPage, MutedNote (Overview).
import { BellOff } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import type { App } from '@/api/types'
import { useUpdateApp } from '@/api/hooks'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { useUnsaved } from '@/lib/unsaved'
import { dateTime, errorText } from '@/lib/utils'
import { Field, SettingsBlock } from './settingsLayout'

type Choice = 'off' | 'forever' | 'day' | 'week' | 'until'

const CHOICES: [Choice, string][] = [
  ['off', 'Not muted'],
  ['forever', 'Muted until I turn it off'],
  ['day', 'Muted for 1 day'],
  ['week', 'Muted for 1 week'],
  ['until', 'Muted until a date and time'],
]

/** "Alerts muted until 3 Nov, 14:00. App down still alerts." or '' when not muted now. */
export function muteText(app: App): string {
  if (!app.alerts_mute_active) return ''
  const when = app.alerts_muted_until
    ? `until ${dateTime(app.alerts_muted_until)}`
    : 'until an admin turns it off'
  const down = app.alerts_mute_down ? 'App down is muted too.' : 'App down still alerts.'
  return `Alerts muted ${when}. ${down}`
}

/** A datetime-local value (local time, minutes) for a Date. */
function localInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

function startChoice(app: App): Choice {
  if (!app.alerts_mute_active) return 'off'
  return app.alerts_muted_until ? 'until' : 'forever'
}

/** The PATCH body for a choice; null when the picked time is missing or not in the future. */
export function muteBody(
  choice: Choice,
  untilLocal: string,
  muteDown: boolean,
  now: Date = new Date(),
): {
  alerts_mute: 'off' | 'forever' | 'until'
  alerts_muted_until?: string
  alerts_mute_down?: boolean
} | null {
  if (choice === 'off') return { alerts_mute: 'off' }
  if (choice === 'forever') return { alerts_mute: 'forever', alerts_mute_down: muteDown }
  let until: Date
  if (choice === 'day') until = new Date(now.getTime() + 86_400_000)
  else if (choice === 'week') until = new Date(now.getTime() + 7 * 86_400_000)
  else {
    until = new Date(untilLocal)
    if (!untilLocal || Number.isNaN(until.getTime()) || until <= now) return null
  }
  return {
    alerts_mute: 'until',
    alerts_muted_until: until.toISOString(),
    alerts_mute_down: muteDown,
  }
}

export function AlertsMuteBlock({ app }: { app: App }) {
  const update = useUpdateApp(app.id)
  const first = startChoice(app)
  const [choice, setChoice] = useState<Choice>(first)
  const [until, setUntil] = useState(
    app.alerts_mute_active && app.alerts_muted_until
      ? localInput(new Date(app.alerts_muted_until))
      : '',
  )
  const [muteDown, setMuteDown] = useState(app.alerts_mute_down)
  const dirty =
    choice !== first || muteDown !== app.alerts_mute_down || choice === 'day' || choice === 'week'
  useUnsaved('Alerts', choice !== first || muteDown !== app.alerts_mute_down)
  const body = muteBody(choice, until, muteDown)
  const now = muteText(app)

  return (
    <SettingsBlock
      id="alerts"
      title="Alerts"
      hint="Muted alerts still show in Alerts, but no channel gets them."
      more="Test alerts are never muted. Alerts held for quiet hours or a rate limit are dropped if the app is muted before they go out. Channel rules in Settings → Notifications still apply once the mute ends."
    >
      <p className="flex items-center gap-2 text-sm">
        {now && <BellOff className="size-4 text-muted" aria-hidden />}
        {now || 'Alerts on: every channel gets this app’s alerts by its rule.'}
      </p>
      <div className="grid grid-cols-2 gap-4">
        <Field label="Mute" htmlFor="app-mute">
          <Select id="app-mute" value={choice} onValueChange={(v) => setChoice(v as Choice)}>
            {CHOICES.map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </Select>
        </Field>
        {choice === 'until' && (
          <Field label="Until" htmlFor="app-mute-until" hint="Your computer's time zone.">
            <Input
              id="app-mute-until"
              type="datetime-local"
              value={until}
              onChange={(e) => setUntil(e.target.value)}
            />
          </Field>
        )}
      </div>
      {choice !== 'off' && (
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-brand"
            checked={muteDown}
            onChange={(e) => setMuteDown(e.target.checked)}
          />
          Mute App down and back up too
        </label>
      )}
      <Button
        disabled={update.isPending || !dirty || body === null}
        onClick={() =>
          body &&
          update.mutate(body, {
            onSuccess: (a) => toast.success(muteText(a) || 'Alerts on again'),
            onError: (e) => toast.error(errorText(e)),
          })
        }
      >
        Save
      </Button>
    </SettingsBlock>
  )
}

/** The one line on Overview while the app's alerts are muted, linking to the setting. */
export function MutedNote({ app }: { app: App }) {
  if (!app.alerts_mute_active) return null
  const until = app.alerts_muted_until ? ` until ${dateTime(app.alerts_muted_until)}` : ''
  return (
    <Link
      to={`/apps/${app.id}/settings#alerts`}
      title={muteText(app)}
      className="inline-flex items-center gap-1 text-xs underline-offset-2 hover:underline"
    >
      <BellOff className="size-3.5" aria-hidden />
      Alerts muted{until}
    </Link>
  )
}
