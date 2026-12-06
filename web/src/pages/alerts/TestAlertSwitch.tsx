// TestAlertSwitch (top of Alerts → What to alert on, under the reminder switch, admins only): "Send a test
// alert every N days", off by default, saved at once through the follow-up settings with the
// others sent back as saved; shown only while a connected channel would get a test. testLine says
// in one plain sentence when the next one goes out and, when the newest test failed on a channel,
// which. If it arrives, it arrives.
// Uses: hooks-alert-chain (useAlertChain, useSaveAlertChain, chainBody), lib/channelRules (names),
// ui/select, lib/utils.
// Used by: AlertsPage.
import { toast } from 'sonner'
import {
  type AlertChain,
  type TestAlert,
  chainBody,
  useAlertChain,
  useSaveAlertChain,
} from '@/api/hooks-alert-chain'
import { Select } from '@/components/ui/select'
import { CHANNEL_NAMES } from '@/lib/channelRules'
import type { AlertChannel } from '@/lib/integrationTypes'
import { dateOnly, errorText } from '@/lib/utils'

const channelName = (id: string) => CHANNEL_NAMES[id as AlertChannel] ?? id

function names(ids: string[]): string {
  const all = ids.map(channelName)
  return all.length < 2 ? (all[0] ?? '') : `${all.slice(0, -1).join(', ')} and ${all.at(-1)}`
}

/** The newest test's failures and the next timed one, or null when there is nothing to say. */
export function testLine(test: TestAlert): string | null {
  const parts: string[] = []
  const last = test.last
  if (last && last.failed.length > 0)
    parts.push(`The test alert on ${dateOnly(last.at)} failed on ${names(last.failed)}.`)
  if (test.enabled && test.next_at) parts.push(`Next one on ${dateOnly(test.next_at)}.`)
  return parts.length ? parts.join(' ') : null
}

export function TestAlertSwitch() {
  const q = useAlertChain()
  if (!q.data?.test.channels.length) return null
  return <TestAlertRow data={q.data} />
}

function TestAlertRow({ data }: { data: AlertChain }) {
  const save = useSaveAlertChain()
  const { enabled: on, days, day_choices: choices } = data.test
  const line = testLine(data.test)

  function put(next: { test_enabled?: boolean; test_days?: number }, done: string) {
    save.mutate(
      { ...chainBody(data), ...next },
      {
        onSuccess: () => toast.success(done),
        onError: (e) => toast.error(errorText(e)),
      },
    )
  }

  return (
    <div className="flex min-h-10 flex-wrap items-center gap-4" data-testid="test-alert-switch">
      <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
        <input
          type="checkbox"
          className="size-4 cursor-pointer accent-brand"
          checked={on}
          disabled={save.isPending}
          onChange={() =>
            put({ test_enabled: !on }, on ? 'Test alerts off' : `Test alert every ${days} days`)
          }
        />
        Send a test alert every
      </label>
      <Select
        aria-label="How often to send a test alert"
        className="w-32"
        value={days}
        disabled={!on || save.isPending}
        onValueChange={(v) => put({ test_days: Number(v) }, `Test alert every ${v} days`)}
      >
        {choices.map((d) => (
          <option key={d} value={d}>
            {d} days
          </option>
        ))}
      </Select>
      {line && (
        <span className="text-sm text-muted" data-testid="test-alert-line">
          {line}
        </span>
      )}
    </div>
  )
}
