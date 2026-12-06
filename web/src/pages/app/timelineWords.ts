// The words of the app timeline, pure and tested: the label on each day's line ("Deploy",
// "4 opened · 9 fixed", "Header removed", "2 changes") and the one sentence under the chart, worked
// out from the data alone ("2 deploys in 30 days. The score went from 69 to 70 after the first.").
// Nothing is said that the data doesn't show.
// Uses: timelineData. Used by: AppTimeline, TimelineChart (and their tests).
import type { Timeline } from '@/api/hooks-timeline'
import { type ChangeMark, type DeployMark, type IssueMark, byDay, dayWords } from './timelineData'

/** The one kind of event the chart shows at a time. */
export type EventKind = 'deploys' | 'issues' | 'changes'

const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

export function deployLabel(items: DeployMark[]): string {
  if (items.length === 1) return items[0].kind === 'push' ? 'Push' : 'Deploy'
  const deploys = items.filter((d) => d.kind !== 'push').length
  const pushes = items.length - deploys
  return [deploys && count(deploys, 'deploy'), pushes && count(pushes, 'push', 'pushes')]
    .filter(Boolean)
    .join(' · ')
}

export function issueLabel(items: IssueMark[]): string {
  const opened = items.filter((i) => i.kind === 'opened').length
  const fixed = items.length - opened
  return [opened && `${opened} opened`, fixed && `${fixed} fixed`].filter(Boolean).join(' · ')
}

/** A change's title, short: the part before a colon or comma, cut at a word near 26 characters. */
export function shortChange(title: string): string {
  const head = title.split(/:|, /)[0].trim()
  if (head.length <= 26) return head
  const cut = head.slice(0, 26)
  const space = cut.lastIndexOf(' ')
  return `${(space > 10 ? cut.slice(0, space) : cut.slice(0, 25)).trimEnd()}…`
}

export function changeLabel(items: ChangeMark[]): string {
  return items.length === 1 ? shortChange(items[0].title) : count(items.length, 'change')
}

/** The score just before a deploy and the first one after it, from a report that finished before
 *  the next deploy or push (so the change is this one's). Null when either is missing. */
function scoreAround(t: Timeline, at: string, next?: string) {
  const ms = Date.parse(at)
  const before = t.scores.filter((p) => Date.parse(p.at) < ms).pop()
  const after = t.scores.find(
    (p) => Date.parse(p.at) >= ms && (!next || Date.parse(p.at) < Date.parse(next)),
  )
  return before && after ? { before: before.overall, after: after.overall } : null
}

function deploySentence(t: Timeline, lead: string): string {
  const all = [...t.deploys].sort((a, b) => a.at.localeCompare(b.at))
  if (all.length === 0) return `No deploys or pushes in the last ${t.days} days.`
  const deploys = all.filter((d) => d.kind !== 'push').length
  const pushes = all.length - deploys
  const head = [deploys && count(deploys, 'deploy'), pushes && count(pushes, 'push', 'pushes')]
    .filter(Boolean)
    .join(' and ')
  const which: [number, string][] =
    all.length === 1
      ? [[0, 'it']]
      : [
          [0, 'the first'],
          [all.length - 1, 'the last'],
        ]
  const parts = which.flatMap(([i, name]) => {
    const s = scoreAround(t, all[i].at, all[i + 1]?.at)
    if (!s) return []
    return s.before === s.after
      ? [`stayed at ${s.after} after ${name}`]
      : [`went from ${s.before} to ${s.after} after ${name}`]
  })
  // "went from 82 to 78 after the first and from 78 to 61 after the last"
  if (parts.length === 2 && parts.every((p) => p.startsWith('went ')))
    parts[1] = parts[1].slice('went '.length)
  const score = parts.length ? ` The score ${parts.join(' and ')}.` : ''
  return `${lead}${head} in ${t.days} days.${score}`
}

function issueSentence(t: Timeline, lead: string): string {
  const opened = t.issues.filter((i) => i.kind === 'opened')
  const fixed = t.issues.length - opened.length
  if (t.issues.length === 0) return `No issues opened or fixed in the last ${t.days} days.`
  // "none fixed" only when the list is whole: a cut one may have lost the other kind.
  const none = (what: string) => (lead ? '.' : `, none ${what}.`)
  const head =
    opened.length && fixed
      ? `${count(opened.length, 'issue')} opened and ${fixed} fixed in ${t.days} days.`
      : opened.length
        ? `${count(opened.length, 'issue')} opened in ${t.days} days${none('fixed')}`
        : `${count(fixed, 'issue')} fixed in ${t.days} days${none('opened')}`
  // The day most of them opened on, when one day holds more than half of four or more.
  const days = byDay(opened, { since: 0, until: 1 })
  const top = days.reduce<(typeof days)[number] | null>(
    (a, b) => (!a || b.items.length > a.items.length ? b : a),
    null,
  )
  const most =
    top && days.length > 1 && opened.length >= 4 && top.items.length * 2 > opened.length
      ? ` ${top.items.length} of the ${opened.length} opened on ${dayWords(top.items[0].at)}.`
      : ''
  return `${lead}${head}${most}`
}

function changeSentence(t: Timeline, lead: string): string {
  if (!t.changes_checked) return 'Changes on the live site are not checked for this app.'
  const all = [...t.changes].sort((a, b) => a.at.localeCompare(b.at))
  if (all.length === 0) return `No changes seen on the live site in the last ${t.days} days.`
  const latest = all[all.length - 1]
  const seen = `${lead}${count(all.length, 'change')} seen on the live site in ${t.days} days`
  return all.length === 1
    ? `${seen}, on ${dayWords(latest.at)}: ${latest.title}.`
    : `${seen}. The latest, on ${dayWords(latest.at)}: ${latest.title}.`
}

/** The sentence under the chart for the kind shown. A kind the API cut to its newest marks says
 *  "At least", since its counts are then a floor. */
export function summary(t: Timeline, kind: EventKind): string {
  const lead = t.cut.includes(kind) ? 'At least ' : ''
  if (kind === 'deploys') return deploySentence(t, lead)
  if (kind === 'issues') return issueSentence(t, lead)
  return changeSentence(t, lead)
}
