// ChannelRuleDialog: edits one alert channel's rule on Settings → Notifications: which apps (all,
// new ones too, or picked ones), which alert kinds (every kind that is on, or picked ones; kinds off
// for everyone can't be picked), the lowest severity sent, quiet hours with their time zone and a
// rate limit, with the site-down exception shown in plain words. Reset puts the default back.
// Uses: hooks-alerts (useSaveAlertRule), lib/channelRules, lib/alertKinds, EmptyState (StateNote),
// ui/*. Used by: NotificationsTab.
import { useState } from 'react'
import { toast } from 'sonner'
import { useSaveAlertRule } from '@/api/hooks-alerts'
import type { AlertRules, ChannelRule, ChannelRules } from '@/api/types'
import { StateNote } from '@/components/EmptyState'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { kindLabel } from '@/lib/alertKinds'
import { CHANNEL_NAMES, DEFAULT_RULE, FLOOR_LABEL, editable, timeZones } from '@/lib/channelRules'
import type { AlertChannel } from '@/lib/integrationTypes'
import { errorText } from '@/lib/utils'

/** What still stops the rule from saving, in words; '' when it can be saved. */
export function ruleProblem(rule: ChannelRule): string {
  if (rule.all_apps === false && !rule.app_ids?.length) return 'Pick at least one app, or All apps.'
  if ((rule.quiet_start || rule.quiet_end) && !(rule.quiet_start && rule.quiet_end))
    return 'Quiet hours need a start and an end time.'
  if (rule.quiet_start && rule.quiet_start === rule.quiet_end)
    return 'Quiet hours can’t start and end at the same time.'
  const rate = rule.rate_minutes ?? 0
  if (!Number.isInteger(rate) || rate < 0 || rate > 1440)
    return 'The rate limit is whole minutes from 0 to 1440.'
  return ''
}

export function ChannelRuleDialog({
  channel,
  data,
  open,
  onOpenChange,
}: {
  channel: ChannelRules
  data: AlertRules
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
        {open && <RuleForm channel={channel} data={data} done={() => onOpenChange(false)} />}
      </DialogContent>
    </Dialog>
  )
}

function RuleForm({
  channel,
  data,
  done,
}: {
  channel: ChannelRules
  data: AlertRules
  done: () => void
}) {
  const save = useSaveAlertRule()
  const [rule, setRule] = useState<ChannelRule>(() => editable(channel.rule))
  const name = CHANNEL_NAMES[channel.channel as AlertChannel]
  const on = new Set(data.kinds.filter((k) => k.on).map((k) => k.kind))
  const set = (patch: Partial<ChannelRule>) => setRule((r) => ({ ...r, ...patch }))
  const toggle = (list: (number | string)[], v: number | string) =>
    list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
  const quiet = rule.quiet_start != null || rule.quiet_end != null
  const problem = ruleProblem(rule)

  function submit() {
    save.mutate(
      { channel: channel.channel as AlertChannel, rule },
      {
        onSuccess: () => {
          toast.success(`${name} rule saved`)
          done()
        },
        onError: (e) => toast.error(errorText(e)),
      },
    )
  }

  return (
    <div className="space-y-6">
      <div>
        <DialogTitle>{name}: what it sends</DialogTitle>
        <DialogDescription>
          Every alert is still listed on the Alerts page. This rule only decides what {name} gets
          and when.
        </DialogDescription>
      </div>

      <fieldset className="space-y-2.5">
        <legend className="mb-2 text-sm font-medium">Apps</legend>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="radio"
            name="apps"
            className="size-4 accent-brand"
            checked={rule.all_apps !== false}
            onChange={() => set({ all_apps: true, app_ids: [] })}
          />
          All apps, and new apps as they are added
        </label>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="radio"
            name="apps"
            className="size-4 accent-brand"
            checked={rule.all_apps === false}
            onChange={() => set({ all_apps: false })}
          />
          Only the apps I pick
        </label>
        {rule.all_apps === false && (
          <div className="ml-6 grid grid-cols-2 gap-x-6 gap-y-2">
            {data.apps.map((a) => (
              <label key={a.id} className="flex cursor-pointer items-center gap-2.5 text-sm">
                <input
                  type="checkbox"
                  className="size-4 accent-brand"
                  checked={rule.app_ids?.includes(a.id) ?? false}
                  onChange={() => set({ app_ids: toggle(rule.app_ids ?? [], a.id) as number[] })}
                />
                {a.name}
              </label>
            ))}
            {data.apps.length === 0 && <p className="text-sm text-muted">No apps yet.</p>}
          </div>
        )}
        <p className="text-xs text-muted">
          Alerts that aren’t about one app (servers, MCP approvals) always pass this filter.
        </p>
      </fieldset>

      <fieldset className="space-y-2.5">
        <legend className="mb-2 text-sm font-medium">Alert kinds</legend>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="radio"
            name="kinds"
            className="size-4 accent-brand"
            checked={rule.kinds == null}
            onChange={() => set({ kinds: null })}
          />
          Every kind that is on
        </label>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="radio"
            name="kinds"
            className="size-4 accent-brand"
            checked={rule.kinds != null}
            onChange={() => set({ kinds: [...on] })}
          />
          Only these kinds
        </label>
        {rule.kinds != null && (
          <div className="ml-6 grid grid-cols-2 gap-x-6 gap-y-2">
            {data.kinds.map(({ kind, on: isOn }) => (
              <label
                key={kind}
                className="flex cursor-pointer items-center gap-2.5 text-sm has-[:disabled]:cursor-default has-[:disabled]:text-muted"
              >
                <input
                  type="checkbox"
                  className="size-4 accent-brand"
                  disabled={!isOn}
                  checked={isOn && (rule.kinds?.includes(kind) ?? false)}
                  onChange={() => set({ kinds: toggle(rule.kinds ?? [], kind) as string[] })}
                />
                {kindLabel(kind)}
                {!isOn && <span className="text-xs">(off for everyone)</span>}
              </label>
            ))}
          </div>
        )}
      </fieldset>

      <div className="space-y-1.5">
        <Label htmlFor="rule-floor">Lowest severity sent</Label>
        <Select
          id="rule-floor"
          className="w-56"
          value={rule.min_severity ?? 'any'}
          onValueChange={(v) =>
            set({
              min_severity: v === 'any' ? null : (v as 'medium' | 'critical'),
            })
          }
        >
          {Object.entries(FLOOR_LABEL).map(([v, label]) => (
            <option key={v} value={v}>
              {label}
            </option>
          ))}
        </Select>
        <p className="text-xs text-muted">
          Alerts without a severity, like Score dropped or MCP approval, always pass.
        </p>
      </div>

      <fieldset className="space-y-2.5">
        <legend className="mb-2 text-sm font-medium">Quiet hours</legend>
        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-brand"
            checked={quiet}
            onChange={() =>
              set(
                quiet
                  ? { quiet_start: null, quiet_end: null, quiet_tz: null }
                  : { quiet_start: '22:00', quiet_end: '07:00' },
              )
            }
          />
          Hold alerts during quiet hours and send them as one message when they end
        </label>
        {quiet && (
          <div className="ml-6 flex flex-wrap items-end gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="quiet-from">From</Label>
              <Input
                id="quiet-from"
                type="time"
                className="w-32"
                value={rule.quiet_start ?? ''}
                onChange={(e) => set({ quiet_start: e.target.value || null })}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="quiet-to">To</Label>
              <Input
                id="quiet-to"
                type="time"
                className="w-32"
                value={rule.quiet_end ?? ''}
                onChange={(e) => set({ quiet_end: e.target.value || null })}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="quiet-tz">Time zone</Label>
              <Select
                id="quiet-tz"
                className="w-64"
                search
                searchPlaceholder="Search time zones"
                value={rule.quiet_tz === data.time_zone ? '' : (rule.quiet_tz ?? '')}
                onValueChange={(v) => set({ quiet_tz: v || null })}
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
        )}
      </fieldset>

      <div className="space-y-1.5">
        <Label htmlFor="rule-rate">Rate limit: at most 1 message per this many minutes</Label>
        <Input
          id="rule-rate"
          type="number"
          min={0}
          max={1440}
          className="w-32"
          value={rule.rate_minutes ?? 0}
          onChange={(e) => set({ rate_minutes: Number(e.target.value) })}
        />
        <p className="text-xs text-muted">
          0 is no limit. Extra alerts in the window are sent as one message (“3 more alerts”) when
          it ends.
        </p>
      </div>

      <StateNote tone="info">{data.daily_cap_text}</StateNote>

      <StateNote tone="info">
        <span className="font-medium text-fg">Exception: </span>
        {data.always_now_text}
      </StateNote>

      <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
        <Button disabled={save.isPending || problem !== ''} onClick={submit}>
          Save rule
        </Button>
        <Button variant="ghost" onClick={() => setRule({ ...DEFAULT_RULE })}>
          Reset to default
        </Button>
        {problem && <span className="text-sm text-critical-text">{problem}</span>}
      </div>
    </div>
  )
}
