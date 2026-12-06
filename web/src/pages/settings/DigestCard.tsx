// DigestCard (Settings → Notifications, admins only): the weekly digest, one summary a week instead
// of many alerts. On/off, the day and hour, the time zone (like quiet hours), and the channels:
// email goes to each person who opted in from Settings → Account, the others get one message each.
// Shows when the next one goes out and the last one went, and "Send a test digest now".
// Uses: hooks-digest, lib/channelRules (names, time zones), ui/*. Used by: NotificationsTab.
import { Send } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type DigestIn,
  type DigestSettings,
  useDigest,
  useSaveDigest,
  useSendTestDigest,
} from '@/api/hooks-digest'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { CHANNEL_NAMES, timeZones } from '@/lib/channelRules'
import type { AlertChannel } from '@/lib/integrationTypes'
import { dateTime, errorText } from '@/lib/utils'

export const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
type DigestChannel = Exclude<AlertChannel, 'pagerduty'>
const CHANNELS: DigestChannel[] = [
  'email',
  'ntfy',
  'telegram',
  'webhook',
  'slack',
  'discord',
  'teams',
  'matrix',
  'googlechat',
]
const HOURS = Array.from({ length: 24 }, (_, h) => h)

export function DigestCard() {
  const q = useDigest()
  if (q.isLoading) return <CardSkeleton lines={4} />
  if (!q.data)
    return <p className="text-sm text-muted">{errorText(q.error, 'Could not load the digest')}</p>
  return <DigestForm data={q.data} />
}

function pick(d: DigestSettings): DigestIn {
  return { enabled: d.enabled, day: d.day, hour: d.hour, tz: d.tz ?? null, channels: d.channels }
}

/** What's wrong with the form, in words, or null when it can be saved. */
export function digestProblem(v: DigestIn): string | null {
  if (v.enabled && (v.channels ?? []).length === 0)
    return 'Pick at least one channel, or turn the digest off.'
  return null
}

function DigestForm({ data }: { data: DigestSettings }) {
  const [v, setV] = useState<DigestIn>(() => pick(data))
  const save = useSaveDigest()
  const test = useSendTestDigest()
  const set = (part: Partial<DigestIn>) => setV((cur) => ({ ...cur, ...part }))
  const chans = v.channels ?? []
  const problem = digestProblem(v)
  const dirty = JSON.stringify(v) !== JSON.stringify(pick(data))

  function toggle(ch: DigestChannel) {
    set({ channels: chans.includes(ch) ? chans.filter((c) => c !== ch) : [...chans, ch] })
  }

  return (
    <Card data-testid="digest-card">
      <CardHeader>
        <CardTitle>Weekly digest</CardTitle>
        <Button
          variant="ghost"
          size="sm"
          disabled={test.isPending || dirty}
          title={dirty ? 'Save first: the test uses the saved channels' : undefined}
          onClick={() =>
            test.mutate(undefined, {
              onSuccess: (r) => toast.success(`Test digest queued for ${r.to.join(', ')}`),
              onError: (e) => toast.error(errorText(e)),
            })
          }
        >
          <Send /> Send a test digest now
        </Button>
      </CardHeader>
      <CardBody className="space-y-5">
        <p className="max-w-2xl text-sm text-muted">
          One summary a week instead of many alerts: per app the score change, issues new, fixed and
          back again, the top 3 next steps, uptime and open critical issues, with links to the
          dashboard. Never secret values or evidence. Alerts keep working as set above.
        </p>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
          <input
            type="checkbox"
            className="size-4 accent-brand"
            checked={v.enabled ?? false}
            onChange={() => set({ enabled: !v.enabled })}
          />
          Send a weekly digest
        </label>
        <div className="flex flex-wrap items-end gap-4">
          <div className="space-y-1.5">
            <Label htmlFor="digest-day">Day</Label>
            <Select
              id="digest-day"
              className="w-40"
              value={v.day ?? 0}
              onValueChange={(v) => set({ day: Number(v) })}
            >
              {DAYS.map((d, i) => (
                <option key={d} value={i}>
                  {d}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="digest-hour">Hour</Label>
            <Select
              id="digest-hour"
              className="w-28"
              value={v.hour ?? 8}
              onValueChange={(v) => set({ hour: Number(v) })}
            >
              {HOURS.map((h) => (
                <option key={h} value={h}>
                  {String(h).padStart(2, '0')}:00
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="digest-tz">Time zone</Label>
            <Select
              id="digest-tz"
              className="w-64"
              search
              searchPlaceholder="Search time zones"
              value={v.tz === data.time_zone ? '' : (v.tz ?? '')}
              onValueChange={(v) => set({ tz: v || null })}
            >
              <option value="">Server time zone ({data.time_zone})</option>
              {timeZones(data.time_zone)
                .filter((z) => z !== data.time_zone)
                .map((z) => (
                  <option key={z} value={z}>
                    {z}
                  </option>
                ))}
            </Select>
          </div>
        </div>
        <fieldset className="space-y-2.5">
          <legend className="mb-2 text-sm font-medium">Where it goes</legend>
          {CHANNELS.map((ch) => {
            const ready = data.ready[ch] ?? false
            return (
              <label key={ch} className="flex cursor-pointer items-center gap-2.5 text-sm">
                <input
                  type="checkbox"
                  className="size-4 accent-brand"
                  checked={chans.includes(ch)}
                  onChange={() => toggle(ch)}
                />
                {ch === 'email'
                  ? `Email to each person who opted in (${data.opted_in} so far, in Settings → Account)`
                  : CHANNEL_NAMES[ch]}
                {!ready && <span className="text-xs text-muted">(not connected)</span>}
              </label>
            )
          })}
        </fieldset>
        <p className="text-xs text-muted" data-testid="digest-when">
          {data.next_at ? `Next digest: ${dateTime(data.next_at)}.` : 'The digest is off.'}{' '}
          {data.last_sent_at ? `Last sent ${dateTime(data.last_sent_at)}.` : 'None sent yet.'} Quiet
          hours and rate limits don’t apply to it; it goes out once a week at the hour you pick.
        </p>
        {problem && (
          <p role="alert" className="text-sm text-critical">
            {problem}
          </p>
        )}
        <Button
          disabled={save.isPending || !!problem || !dirty}
          onClick={() =>
            save.mutate(v, {
              onSuccess: () => toast.success('Weekly digest saved'),
              onError: (e) => toast.error(errorText(e)),
            })
          }
        >
          Save digest
        </Button>
      </CardBody>
    </Card>
  )
}
