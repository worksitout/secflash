// FollowUpCards (Settings → Notifications, admins only): FollowUpCard, send a critical alert again
// when nobody opened it (after how long, an optional second channel). The reminder about a critical
// issue that stays open and the timed test alert are set at the top of the Alerts page
// (pages/alerts/ReminderSwitch, TestAlertSwitch); a save here sends them back as saved.
// Uses: hooks-alert-chain, lib/channelRules (names), ui/*.
// Used by: NotificationsTab.
import { useState } from 'react'
import { toast } from 'sonner'
import {
  type AlertChain,
  type AlertChainIn,
  chainBody,
  useAlertChain,
  useSaveAlertChain,
} from '@/api/hooks-alert-chain'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { CHANNEL_NAMES } from '@/lib/channelRules'
import type { AlertChannel } from '@/lib/integrationTypes'
import { errorText } from '@/lib/utils'

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

export function FollowUpCards({ connected }: { connected: AlertChannel[] }) {
  const q = useAlertChain()
  if (q.isLoading) return <CardSkeleton lines={4} />
  if (!q.data)
    return <p className="text-sm text-muted">{errorText(q.error, 'Could not load follow-ups')}</p>
  return <FollowUpCard data={q.data} connected={connected} />
}

/** The card's edits over the saved settings. A save sends the saved values with this card's
 * edits on top, so the switches on the Alerts page are never written back stale. */
function useChainForm(data: AlertChain, saved: string) {
  const [edits, setEdits] = useState<Partial<AlertChainIn>>({})
  const save = useSaveAlertChain()
  const base = chainBody(data)
  const v = { ...base, ...edits }
  return {
    v,
    set: (part: Partial<AlertChainIn>) => setEdits((cur) => ({ ...cur, ...part })),
    dirty: JSON.stringify(v) !== JSON.stringify(base),
    busy: save.isPending,
    submit: () =>
      save.mutate(v, {
        onSuccess: () => {
          setEdits({})
          toast.success(saved)
        },
        onError: (e) => toast.error(errorText(e)),
      }),
  }
}

export function FollowUpCard({ data, connected }: { data: AlertChain; connected: AlertChannel[] }) {
  const follow = data.follow_up
  const form = useChainForm(data, 'Follow-ups saved')
  // The saved second channel stays in the list even when it was disconnected since.
  const picked = form.v.repeat_channel
  const second = picked && !connected.includes(picked) ? [...connected, picked] : connected
  return (
    <Card data-testid="follow-up-card">
      <CardHeader>
        <CardTitle>When nobody reacts</CardTitle>
      </CardHeader>
      <CardBody className="space-y-5">
        <div className="flex flex-wrap items-end gap-4">
          <div className="space-y-1.5">
            <Label htmlFor="repeat-hours">Send a critical alert again if nobody opened it</Label>
            <Select
              id="repeat-hours"
              className="w-44"
              value={form.v.repeat_hours}
              onValueChange={(v) => form.set({ repeat_hours: Number(v) })}
            >
              <option value={0}>Off</option>
              {follow.repeat_choices.map((h) => (
                <option key={h} value={h}>
                  After {plural(h, 'hour')}
                </option>
              ))}
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="repeat-channel">Second channel for repeats</Label>
            <Select
              id="repeat-channel"
              className="w-44"
              disabled={form.v.repeat_hours === 0}
              value={picked ?? ''}
              onValueChange={(v) => form.set({ repeat_channel: v ? (v as AlertChannel) : null })}
            >
              <option value="">None</option>
              {second.map((ch) => (
                <option key={ch} value={ch}>
                  {CHANNEL_NAMES[ch]}
                </option>
              ))}
            </Select>
          </div>
        </div>
        <Button disabled={form.busy || !form.dirty} onClick={form.submit}>
          Save
        </Button>
      </CardBody>
    </Card>
  )
}
