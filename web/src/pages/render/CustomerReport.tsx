// The customer version of a report, as one printed document: what a client who asks "were you
// tested?" is handed. The site and the date, the overall score and how many issues were found
// (per severity, with how many are at each confidence level),
// what the summary is and is not, then each area with its score, its counts and which of its
// parts were checked, and every check that ran with how it ended. It never says the site is safe,
// and it shows nothing that was found: the data it gets holds none
// (api/app/services/report_customer.py).
// Laid out for A4 and Letter: a heading stays with what follows it, and no row or block is cut.
// Uses: lucide-react, report (Outcome, util), render/PdfFrame, lib/confidence, src/api/render.
// Used by: pages/render/RenderPage.
import { CircleCheck, CircleDashed } from 'lucide-react'
import type { ReactNode } from 'react'
import type {
  CustomerCheck,
  CustomerGroup,
  CustomerPart,
  CustomerReport,
  PdfBrand,
} from '@/api/render'
import { OutcomeIcon } from '@/components/report/Outcome'
import { DOT, SEV, SEVS, scoreText } from '@/components/report/util'
import { confidenceCounts } from '@/lib/confidence'
import { cn } from '@/lib/utils'
import { PdfFrame } from './PdfFrame'

// Times are in UTC and say so: the PDF is rendered on the server, not in the reader's time zone.
const utc = (iso: string | null, options: Intl.DateTimeFormatOptions) =>
  iso ? new Date(iso).toLocaleString('en-GB', { timeZone: 'UTC', ...options }) : ''
const dayOf = (iso: string | null) => utc(iso, { day: 'numeric', month: 'long', year: 'numeric' })
const timeOf = (iso: string | null) => utc(iso, { hour: '2-digit', minute: '2-digit' })

const MEANING = {
  critical: 'Serious. Should be fixed right away.',
  medium: 'Should be fixed, but is not urgent.',
  info: 'A note. Nothing has to be fixed.',
}
const OUTCOME_MEANS: Partial<Record<CustomerCheck['outcome'], string>> = {
  partial: 'Partial: the check ran but could not finish everything.',
  blocked: 'Stopped or blocked: the site’s firewall stopped the check.',
  crashed: 'Crashed: the check did not run to the end, so its part was not checked.',
  failed: 'Couldn’t run: the check did not run, so its part was not checked.',
  setup: 'Needs setup: the check was not set up, so its part was not checked.',
  not_applicable: 'Doesn’t apply: this check has nothing to test on this site.',
}
// The first rows of a table stay on the page of its heading, so a heading never ends a page
// with one row under it.
const KEPT_WITH_HEADING = 4

function Section({ title, note, children }: { title: string; note?: string; children: ReactNode }) {
  return (
    <section>
      <h2 className="break-after-avoid text-lg">{title}</h2>
      {note && <p className="mt-1 break-after-avoid text-[0.8125rem] text-muted">{note}</p>}
      <div className="mt-4">{children}</div>
    </section>
  )
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="mt-0.5 font-medium">{children}</dd>
    </div>
  )
}

function Title({ c, day }: { c: CustomerReport; day: string }) {
  const { host, name } = c.app
  return (
    <div>
      <h1 className="text-[1.75rem] leading-tight">Security test summary</h1>
      <p className="mt-2 text-base">
        {host ? <span className="font-mono">{host}</span> : name}
        {host && name && name !== host && <span className="text-muted"> · {name}</span>}
      </p>
      <dl className="mt-5 flex gap-x-12 text-[0.8125rem]">
        <Fact label="Tested on">{day || 'Not finished'}</Fact>
        <Fact label="Report">
          <span className="font-mono">{c.report.id}</span>
        </Fact>
        <Fact label="Type">{c.report.kind_label}</Fact>
      </dl>
    </div>
  )
}

function Glance({ c }: { c: CustomerReport }) {
  const { score, groups_counted: counted, groups_total: total } = c.overall
  const areas = `${counted} ${counted === 1 ? 'area' : 'areas'}`
  return (
    <section
      aria-label="Result"
      className="grid break-inside-avoid grid-cols-[190px_minmax(0,1fr)] gap-x-10 gap-y-5 border-y border-line py-6"
    >
      <div>
        <p className="text-xs text-muted">Overall score</p>
        <p className="mt-1.5">
          <span
            className={cn(
              'font-heading text-[3.25rem] leading-none font-extrabold',
              scoreText(score),
            )}
          >
            {score ?? 'None'}
          </span>
          {score != null && <span className="text-muted"> out of 100</span>}
        </p>
        <p className="mt-2 text-[0.8125rem] text-muted">
          {score == null
            ? 'No area that was checked has a score.'
            : counted < total
              ? `The average of the ${areas} checked, out of ${total}.`
              : `The average of the ${areas} checked.`}
        </p>
      </div>
      <div>
        <p className="text-xs text-muted">Issues found</p>
        <ul className="mt-1.5">
          {SEVS.map((k) => (
            <li
              key={k}
              className="grid grid-cols-[14px_112px_36px_minmax(0,1fr)] items-baseline gap-x-2 border-line py-1.5 [&:not(:first-child)]:border-t"
            >
              <span className={cn('size-2 self-center rounded-full', DOT[k])} />
              <span className="font-medium">{SEV[k]}</span>
              <span className="text-right font-mono font-semibold">{c.severity[k]}</span>
              <span className="pl-3 text-[0.8125rem] text-muted">
                {MEANING[k]}
                {confidenceCounts(c.severity_confidence?.[k]) && (
                  <span data-confidence-counts={k} className="block">
                    {confidenceCounts(c.severity_confidence?.[k])}
                  </span>
                )}
              </span>
            </li>
          ))}
        </ul>
      </div>
      {c.summary.length > 0 && <p className="col-span-2">{c.summary.join(' ')}</p>}
    </section>
  )
}

function About({ c, day }: { c: CustomerReport; day: string }) {
  const site = c.app.host || c.app.name
  return (
    <section className="break-inside-avoid">
      <h2 className="text-lg">What this summary is</h2>
      <div className="mt-3 grid max-w-[78ch] gap-2.5">
        <p>
          It lists the automated checks that ran against {site}
          {day && ` on ${day}`} and how many issues they found. The team that runs the site ran them
          with SecFlash.
        </p>
        <p>
          It does not say the site has no security problems. Automated checks find known kinds of
          problems. They do not replace a test done by a person, and a part marked partial or not
          checked was not fully tested.
        </p>
        <p>
          Where each issue is and how to fix it stays with the site’s owner. That is left out here
          on purpose.
        </p>
      </div>
    </section>
  )
}

/** The same icon and colour the report gives a check's outcome. */
function ResultIcon({ kind, label }: { kind: CustomerCheck['outcome']; label: string }) {
  return (
    <OutcomeIcon
      outcome={{ kind, label, note: '', progress: '', action: null }}
      className="size-4 shrink-0"
    />
  )
}

function PartIcon({ part }: { part: CustomerPart }) {
  if (part.state === 'checked')
    return <CircleCheck className="size-4 shrink-0 text-ok" aria-hidden />
  if (part.state === 'not_checked')
    return <CircleDashed className="size-4 shrink-0 text-muted" aria-hidden />
  return <ResultIcon kind={part.state} label={part.label} />
}

function Count({ n, children }: { n: number; children: ReactNode }) {
  return (
    // The number sits above its label; in the markup the label still comes first. Packed to the
    // top, so the numbers stay level when one label takes two lines.
    <div className="flex flex-col-reverse justify-end">
      <dt className="mt-0.5 flex items-center gap-1.5 text-xs text-muted">{children}</dt>
      <dd className="font-mono text-base font-semibold">{n}</dd>
    </div>
  )
}

/** One area: its score, how many issues of each kind and passed checks, and its parts. */
function Area({ g }: { g: CustomerGroup }) {
  return (
    <div className="break-inside-avoid">
      <div className="flex items-baseline justify-between gap-4">
        <h3 className="text-base">{g.name}</h3>
        <p className="whitespace-nowrap">
          {g.score == null ? (
            <span className="text-[0.8125rem] text-muted">No score</span>
          ) : (
            <>
              <span className={cn('font-heading text-xl font-extrabold', scoreText(g.score))}>
                {g.score}
              </span>
              <span className="text-xs text-muted"> out of 100</span>
            </>
          )}
        </p>
      </div>
      <p className="mt-1 text-[0.8125rem] text-muted">{g.blurb}</p>
      <dl className="mt-3 grid grid-cols-4 gap-x-3 border-y border-line py-2.5">
        {SEVS.map((k) => (
          <Count key={k} n={g.counts[k]}>
            <span className={cn('size-1.5 rounded-full', DOT[k])} />
            {SEV[k]}
          </Count>
        ))}
        <Count n={g.passed_count}>Passed</Count>
      </dl>
      <ul>
        {g.parts.map((p) => (
          <li
            key={p.name}
            className="flex items-center gap-2 border-b border-line py-1.5 text-[0.8125rem]"
          >
            <PartIcon part={p} />
            <span>{p.name}</span>
            <span className="ml-auto text-muted">{p.label}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

function Areas({ c }: { c: CustomerReport }) {
  return (
    <Section
      title="What was checked"
      note="Each area has a score from 0 to 100, where higher is better, and parts. A part counts as checked only when its check ran to the end."
    >
      <div className="grid grid-cols-2 gap-x-10 gap-y-8">
        {c.groups.map((g) => (
          <Area key={g.key} g={g} />
        ))}
        {c.not_checked.map((name) => (
          <div key={name} className="break-inside-avoid">
            <h3 className="text-base">{name}</h3>
            <p className="mt-3 flex items-center gap-2 border-y border-line py-2.5 text-[0.8125rem] text-muted">
              <CircleDashed className="size-4 shrink-0" aria-hidden />
              Not checked in this test
            </p>
          </div>
        ))}
      </div>
    </Section>
  )
}

const TH = 'px-3 py-2 text-xs font-semibold whitespace-nowrap text-muted'
const TD = 'px-3 py-1.5'

function CheckRow({ x }: { x: CustomerCheck }) {
  return (
    <tr className="break-inside-avoid border-b border-line">
      <td className={TD}>{x.label}</td>
      <td className={cn(TD, 'text-[0.8125rem] text-muted')}>
        {x.attack ? 'Sends test attacks or load' : 'Looks only'}
      </td>
      <td className={TD}>
        <span className="inline-flex items-center gap-2">
          <ResultIcon kind={x.outcome} label={x.outcome_label} />
          {x.outcome_label}
        </span>
      </td>
    </tr>
  )
}

function ChecksRan({ c, day }: { c: CustomerReport; day: string }) {
  const n = c.checks.length
  const from = timeOf(c.report.started_at)
  const to = timeOf(c.report.finished_at)
  const when = day && from && to ? ` on ${day}, from ${from} to ${to} UTC` : ''
  const kinds = [...new Set(c.checks.map((x) => x.outcome))]
  const legend = kinds.map((k) => OUTCOME_MEANS[k]).filter(Boolean)
  const row = (x: CustomerCheck) => <CheckRow key={x.label} x={x} />
  return (
    <Section title="Checks that ran" note={`${n} ${n === 1 ? 'check' : 'checks'} ran${when}.`}>
      <table className="w-full border-collapse text-left">
        <thead>
          <tr className="border-y border-line bg-subhead">
            <th className={TH}>Check</th>
            <th className={TH}>How it tests</th>
            <th className={TH}>Result</th>
          </tr>
        </thead>
        <tbody className="break-inside-avoid">
          {c.checks.slice(0, KEPT_WITH_HEADING).map(row)}
        </tbody>
        <tbody>{c.checks.slice(KEPT_WITH_HEADING).map(row)}</tbody>
      </table>
      {legend.length > 0 && (
        <ul className="mt-3 grid break-inside-avoid gap-1 text-[0.8125rem] text-muted">
          {legend.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
    </Section>
  )
}

export function CustomerReportPage({ c, brand }: { c: CustomerReport; brand: PdfBrand }) {
  const day = dayOf(c.report.finished_at ?? c.report.started_at)
  const footer = [c.report.id, c.app.host || c.app.name, day].filter(Boolean).join(' · ')
  return (
    <PdfFrame brand={brand} kind={day} footer={footer}>
      <article className="grid gap-9 text-sm leading-relaxed">
        <Title c={c} day={day} />
        <Glance c={c} />
        <About c={c} day={day} />
        <Areas c={c} />
        <ChecksRan c={c} day={day} />
      </article>
    </PdfFrame>
  )
}
