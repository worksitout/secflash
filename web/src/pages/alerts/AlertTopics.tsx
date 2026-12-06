// AlertTopics (Alerts → What to alert on, admins only): the groups of alert topics (Uptime,
// Threats, Server...). A group's box switches the whole group; opening a group shows one box per
// topic, a few with a number (disk, memory and processor percent, how slow an app may answer, days
// before a certificate or a domain expires). A closed group says in a line what is on. Nothing is
// saved until Save. Reset to default (after a confirm) saves the list back to what a new install
// has at once; channels and their keys stay.
// Uses: hooks-alerts (useAlertTopics, useSaveAlertTopics, useResetAlertTopics), BulkBar
// (SelectBox), ConfirmDialog, QueryError, skeletons, ui/*. Used by: AlertsPage.
import { ChevronRight, RotateCcw } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { useAlertTopics, useResetAlertTopics, useSaveAlertTopics } from '@/api/hooks-alerts'
import type { AlertTopic, AlertTopicGroup, AlertTopics as Topics } from '@/api/types'
import { SelectBox } from '@/components/BulkBar'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { cn, errorText } from '@/lib/utils'

type Numbers = Record<string, string>

const allTopics = (data: Topics) => data.groups.flatMap((g) => g.topics)
const savedOn = (data: Topics) =>
  allTopics(data)
    .filter((t) => t.on)
    .map((t) => t.id)
const savedNumbers = (data: Topics): Numbers =>
  Object.fromEntries(
    allTopics(data).flatMap((t) => (t.number ? [[t.number.key, String(t.number.value)]] : [])),
  )

/** What is wrong with a typed number, in words, or nothing. */
export function numberProblem(topic: AlertTopic, raw: string): string {
  const n = topic.number
  if (!n) return ''
  const value = Number(raw)
  if (!/^\d+$/.test(raw.trim()) || value < n.low || value > n.high) return `${n.low} to ${n.high}`
  return ''
}

/** A closed group in a line: the topics that are on, with their numbers. */
export function groupSummary(group: AlertTopicGroup, on: Set<string>, numbers: Numbers): string {
  const names = group.topics
    .filter((t) => on.has(t.id))
    .map((t) => {
      if (!t.number) return t.label
      const unit = t.number.after.startsWith('%') ? '%' : ` ${t.number.after}`
      return `${t.label} (${numbers[t.number.key] ?? t.number.value}${unit})`
    })
  return names.length ? names.join(', ') : 'Off'
}

export function AlertTopics() {
  const topics = useAlertTopics()
  if (topics.isLoading) return <CardSkeleton lines={8} />
  if (!topics.data) return <QueryError query={topics} what="the alert list" />
  return <TopicsForm data={topics.data} />
}

function TopicsForm({ data }: { data: Topics }) {
  const save = useSaveAlertTopics()
  const reset = useResetAlertTopics()
  const [resetting, setResetting] = useState(false)
  const [on, setOn] = useState(() => new Set(savedOn(data)))
  const [numbers, setNumbers] = useState(() => savedNumbers(data))
  const [open, setOpen] = useState<Set<string>>(() => new Set())
  const every = allTopics(data)

  const before = savedOn(data)
  const dirty =
    before.length !== on.size ||
    before.some((id) => !on.has(id)) ||
    Object.entries(savedNumbers(data)).some(([k, v]) => numbers[k] !== v)
  const invalid = every.some((t) => t.number && numberProblem(t, numbers[t.number.key] ?? ''))
  // Nothing to reset: what is saved, and what is shown, is what a new install has.
  const isDefault =
    !dirty &&
    every.every((t) => t.on === t.default_on && (!t.number || t.number.value === t.number.default))

  function set(ids: string[], value: boolean) {
    setOn((cur) => {
      const next = new Set(cur)
      for (const id of ids) {
        if (value) next.add(id)
        else next.delete(id)
      }
      return next
    })
  }

  function flip(id: string) {
    setOpen((cur) => {
      const next = new Set(cur)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function load(from: Topics) {
    setOn(new Set(savedOn(from)))
    setNumbers(savedNumbers(from))
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {on.size} of {every.length} on
        </CardTitle>
        <Button variant="ghost" size="sm" disabled={isDefault} onClick={() => setResetting(true)}>
          <RotateCcw /> Reset to default
        </Button>
      </CardHeader>
      <ConfirmDialog
        open={resetting}
        onOpenChange={setResetting}
        title="Reset alert settings?"
        description="The switches and numbers on this tab go back to what a new install has. Alert channels and their keys are not changed."
        confirm="Reset"
        pending={reset.isPending}
        onConfirm={() =>
          reset.mutate(undefined, {
            onSuccess: (fresh) => {
              load(fresh)
              setResetting(false)
              toast.success('Alert settings reset')
            },
            onError: (e) => toast.error(errorText(e)),
          })
        }
      />
      <ul className="divide-y divide-line">
        {data.groups.map((group) => (
          <Group
            key={group.id}
            group={group}
            on={on}
            numbers={numbers}
            open={open.has(group.id)}
            onOpen={() => flip(group.id)}
            onSet={set}
            onNumber={(key, value) => setNumbers((cur) => ({ ...cur, [key]: value }))}
          />
        ))}
      </ul>
      <div className="flex items-center gap-2 border-t border-line px-5 py-3.5">
        <Button
          disabled={!dirty || invalid || save.isPending}
          onClick={() =>
            save.mutate(
              {
                on: [...on],
                numbers: Object.fromEntries(
                  Object.entries(numbers).map(([k, v]) => [k, Number(v)]),
                ),
              },
              {
                onSuccess: () => toast.success('Saved'),
                onError: (e) => toast.error(errorText(e)),
              },
            )
          }
        >
          Save
        </Button>
        {dirty && (
          <Button variant="ghost" onClick={() => load(data)}>
            Discard changes
          </Button>
        )}
      </div>
    </Card>
  )
}

function Group({
  group,
  on,
  numbers,
  open,
  onOpen,
  onSet,
  onNumber,
}: {
  group: AlertTopicGroup
  on: Set<string>
  numbers: Numbers
  open: boolean
  onOpen: () => void
  onSet: (ids: string[], value: boolean) => void
  onNumber: (key: string, value: string) => void
}) {
  const ids = group.topics.map((t) => t.id)
  const count = ids.filter((id) => on.has(id)).length
  const all = count === ids.length
  return (
    <li data-testid={`group-${group.id}`}>
      <div className="flex items-center hover:bg-raised">
        <div className="flex items-center self-stretch pr-4 pl-5">
          <SelectBox
            checked={all}
            mixed={count > 0 && !all}
            label={group.label}
            onChange={() => onSet(ids, !all)}
          />
        </div>
        <button
          type="button"
          aria-expanded={open}
          onClick={onOpen}
          className="flex min-w-0 flex-1 cursor-pointer items-center gap-4 py-3.5 pr-5 text-left"
        >
          <span className="w-44 shrink-0 text-body font-medium">{group.label}</span>
          <span className={cn('min-w-0 flex-1 truncate text-sm text-muted', open && 'invisible')}>
            {groupSummary(group, on, numbers)}
          </span>
          <span className="w-14 shrink-0 text-right text-xs text-muted">
            {count} of {ids.length}
          </span>
          <ChevronRight
            aria-hidden
            className={cn('size-4 shrink-0 text-muted transition-transform', open && 'rotate-90')}
          />
        </button>
      </div>
      {open && (
        <ul className="pb-3">
          {group.topics.map((t) => (
            <TopicRow
              key={t.id}
              topic={t}
              on={on.has(t.id)}
              value={t.number ? (numbers[t.number.key] ?? '') : ''}
              onToggle={() => onSet([t.id], !on.has(t.id))}
              onNumber={onNumber}
            />
          ))}
        </ul>
      )}
    </li>
  )
}

function TopicRow({
  topic,
  on,
  value,
  onToggle,
  onNumber,
}: {
  topic: AlertTopic
  on: boolean
  value: string
  onToggle: () => void
  onNumber: (key: string, value: string) => void
}) {
  const n = topic.number
  const problem = on ? numberProblem(topic, value) : ''
  return (
    <li className="flex h-10 items-center gap-3 pr-5 pl-[3.25rem] text-sm">
      <label className={cn('flex cursor-pointer items-center gap-3', n && 'w-52 shrink-0')}>
        <input
          type="checkbox"
          className="size-4 shrink-0 cursor-pointer accent-brand"
          checked={on}
          onChange={onToggle}
        />
        <span className={on ? undefined : 'text-muted'}>{topic.label}</span>
      </label>
      {n && (
        <span className={cn('flex items-center gap-2 text-muted', !on && 'opacity-50')}>
          {/* One width for the word, so the fields line up from group to group. */}
          <span className="w-12 shrink-0 text-right">{n.before}</span>
          <Input
            type="number"
            inputMode="numeric"
            aria-label={`${topic.label}: ${n.after}`}
            aria-invalid={problem !== ''}
            min={n.low}
            max={n.high}
            disabled={!on}
            value={value}
            onChange={(e) => onNumber(n.key, e.target.value)}
            className="h-8 w-20 px-2 text-center"
          />
          {n.after}
          {problem && <span className="text-xs text-critical">{problem}</span>}
        </span>
      )}
    </li>
  )
}
