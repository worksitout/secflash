// The report's built-in summary and next steps, written from its data with no AI model: the same
// sentences as api/app/services/report_summary.py.
// Uses: api/report. Used by: demo/fixtures/reports.
import type { BuiltInSummary, NextStep, ReportData, Row } from '@/api/report'

const MAX_STEPS = 5
const NAMED = 2
const SEV_RANK: Record<string, number> = { critical: 0, medium: 1, info: 2 }
const GROUP_WEIGHT: Record<string, number> = { security: 0, exposure: 1, email: 2, speed: 3 }

type Draft = Omit<ReportData, 'summary'>

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

function and(items: string[]): string {
  if (items.length <= 1) return items.join('')
  const comma = items.some((i) => i.includes(' and ')) ? ',' : ''
  return `${items.slice(0, -1).join(', ')}${comma} and ${items[items.length - 1]}`
}

const epss = (r: Row) => {
  const v = (r.evidence as Record<string, unknown>).epss_percent
  return typeof v === 'number' ? v : 0
}

function order(a: Row, b: Row): number {
  return (
    (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) ||
    epss(b) - epss(a) ||
    (GROUP_WEIGHT[a.group] ?? 9) - (GROUP_WEIGHT[b.group] ?? 9) ||
    b.points - a.points
  )
}

function nextSteps(r: Draft, rows: Row[]): NextStep[] {
  const names = new Map(r.groups.map((g) => [g.key, g.name]))
  const back = new Set((r.changes?.came_back ?? []).map((c) => c.key))
  return rows
    .filter((x) => x.severity !== 'info' && x.status === 'open')
    .sort((a, b) => b.first_seen.localeCompare(a.first_seen))
    .sort(order)
    .slice(0, MAX_STEPS)
    .map((x) => ({
      key: x.key,
      code: x.code,
      title: x.title,
      severity: x.severity as NextStep['severity'],
      group: x.group,
      group_name: names.get(x.group) ?? x.group,
      finding_id: x.id,
      finding_ids: x.finding_ids,
      kev: false,
      epss: epss(x) || null,
      came_back: back.has(x.key),
      is_new: x.is_new,
    }))
}

function where(r: Draft, sev: 'critical' | 'medium', n: number): string {
  const per = r.groups.flatMap((g) => (g.counts[sev] ? [[g.name, g.counts[sev]] as const] : []))
  if (per.length === 1) {
    const word = n === 1 ? 'in' : n === 2 ? 'both in' : 'all in'
    return `, ${word} ${per[0][0]}`
  }
  return per.length > 1 ? ` (${per.map(([name, k]) => `${name} ${k}`).join(', ')})` : ''
}

function issues(r: Draft, steps: NextStep[]): [string, boolean] {
  const { critical: now, medium: soon, info } = r.severity
  if (now) {
    const named = now <= NAMED
    let text = `${plural(now, 'issue', 'issues')} ${now === 1 ? 'needs' : 'need'} fixing now${where(r, 'critical', now)}`
    if (named)
      text += `: ${and(steps.filter((s) => s.severity === 'critical').slice(0, now).map((s) => s.title))}`
    if (soon) text += `; ${soon} more to fix soon`
    return [`${text}.`, named]
  }
  if (soon)
    return [
      `Nothing needs fixing now; ${plural(soon, 'issue', 'issues')} ${soon === 1 ? 'needs' : 'need'} fixing soon${where(r, 'medium', soon)}.`,
      false,
    ]
  if (info) return [`Nothing needs fixing; ${plural(info, 'note is', 'notes are')} good to know.`, false]
  return ['Nothing needs fixing: everything this report checked passed.', false]
}

const start = (s: NextStep) =>
  `Start with ${s.title} (${s.code})${s.came_back ? ': it came back after being fixed' : ''}.`

function moved(r: Draft): string[] {
  const c = r.changes
  if (!c) return []
  const parts = [
    c.new.length ? `${c.new.length} new` : '',
    c.came_back?.length ? `${c.came_back.length} came back after a fix` : '',
    c.fixed.length ? `${c.fixed.length} fixed` : '',
  ]
  return parts.filter(Boolean)
}

function notChecked(r: Draft): string | null {
  const out: string[] = []
  const groups = r.not_checked.map((g) => g.name)
  if (groups.length && r.report.mode !== 'compact')
    out.push(`Not checked in this report: ${and(groups)}.`)
  const bad = r.ran.filter((x) => x.outcome.kind === 'partial')
  if (bad.length) {
    const o = bad[0].outcome
    const note = o.note.replace(/\.$/, '')
    out.push(`${bad[0].label}: ${note}${o.progress ? ` (${o.progress})` : ''}.`)
  }
  return out.join(' ') || null
}

export function buildSummary(r: Draft, rows: Row[]): BuiltInSummary {
  const steps = nextSteps(r, rows)
  if (r.scan.kind === 'recheck') {
    const row = r.compact_rows[0]
    const fixed = r.report.title.endsWith('fixed')
    const text = !row
      ? 'The re-check ran; the issue is no longer open.'
      : fixed
        ? `The re-check found ${row.title} (${row.code}) fixed.`
        : `The re-check found ${row.title} (${row.code}) still open, so the fix hasn’t taken effect yet.`
    return { summary: text, next_steps: steps, not_checked: notChecked(r), source: 'built-in' }
  }
  const scored = r.groups.filter((g) => g.score !== null)
  const overall = r.overall.score
  const line = scored.map((g) => `${g.name} ${g.score}`)
  const scores =
    scored.length === 1
      ? `${scored[0].name} scored ${scored[0].score} out of 100.`
      : `Overall ${overall} out of 100: ${line.join(', ')}.`
  const [text, named] = issues(r, steps)
  const change = r.changes
    ? moved(r).length
      ? `Since the last report: ${moved(r).join(', ')}.`
      : 'Nothing changed since the last report.'
    : ''
  const first = steps.length && !named ? start(steps[0]) : ''
  const points = [
    {
      label: 'Scores',
      text: (scored.length > 1 ? [`Overall ${overall} out of 100`, ...line] : line).join(' · '),
    },
    { label: 'To fix', text: text.replace(/\.$/, '').replaceAll('; ', ' · ') },
    ...(r.changes
      ? [{ label: 'Since the last report', text: moved(r).join(' · ') || 'Nothing changed' }]
      : []),
    ...(first
      ? [{ label: 'Start with', text: first.replace('Start with ', '').replace(/\.$/, '') }]
      : []),
  ]
  return {
    summary: [scores, text, change, first].filter(Boolean).join(' '),
    points,
    next_steps: steps,
    not_checked: notChecked(r),
    source: 'built-in',
  }
}
