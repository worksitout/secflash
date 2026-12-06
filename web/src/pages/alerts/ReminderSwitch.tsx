// ReminderSwitch (top of Alerts → What to alert on, admins only): the one switch for "still open" reminders
// about critical issues nobody fixed, off by default, and beside it while on how often (every 3,
// 5, 7 or 14 days; 7 when first switched on). Each change saves at once through the follow-up
// settings, with the other follow-ups sent back as saved.
// Uses: hooks-alert-chain (useAlertChain, useSaveAlertChain, chainBody), ui/select, lib/utils.
// Used by: AlertsPage (above TestAlertSwitch).
import { toast } from 'sonner'
import {
  type AlertChain,
  chainBody,
  useAlertChain,
  useSaveAlertChain,
} from '@/api/hooks-alert-chain'
import { Select } from '@/components/ui/select'
import { errorText } from '@/lib/utils'

/** The wait picked when the switch is first turned on. */
export const FIRST_DAYS = 7

export function ReminderSwitch() {
  const q = useAlertChain()
  if (!q.data) return null
  return <ReminderRow data={q.data} />
}

function ReminderRow({ data }: { data: AlertChain }) {
  const save = useSaveAlertChain()
  const days = data.follow_up.reminder_days
  const choices = data.follow_up.reminder_choices
  const on = days > 0

  function put(next: number) {
    save.mutate(
      { ...chainBody(data), reminder_days: next },
      {
        onSuccess: () => toast.success(next ? 'Reminders on' : 'Reminders off'),
        onError: (e) => toast.error(errorText(e)),
      },
    )
  }

  const first = choices.includes(FIRST_DAYS) ? FIRST_DAYS : (choices[0] ?? FIRST_DAYS)
  return (
    <div className="flex min-h-10 flex-wrap items-center gap-4" data-testid="reminder-switch">
      <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
        <input
          type="checkbox"
          className="size-4 cursor-pointer accent-brand"
          checked={on}
          disabled={save.isPending}
          onChange={() => put(on ? 0 : first)}
        />
        Remind me about critical issues I haven't fixed
      </label>
      {on && (
        <Select
          aria-label="How often"
          className="w-44"
          value={days}
          disabled={save.isPending}
          onValueChange={(v) => put(Number(v))}
        >
          {choices.map((d) => (
            <option key={d} value={d}>
              Every {d} days
            </option>
          ))}
        </Select>
      )}
    </div>
  )
}
