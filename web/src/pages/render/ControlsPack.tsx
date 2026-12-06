// The evidence pack: a report by NIST SP 800-53 control, as one printed document. The site, the
// date and the lists used, a table of every control a check looked at, then per control each check
// that ran (when it started, how long it took, what it saw) and each finding (code, status, first
// seen, fixed), and the CWE classes the checks look for. What was checked and found, nothing more.
// Laid out for A4 and Letter: a heading stays with what follows it, and no row is cut.
// Uses: src/api (controls, render), report/util, render/PdfFrame. Used by: pages/render/RenderPage.
import type { ReactNode } from 'react'
import type { ControlRow, ControlRun, ControlsView } from '@/api/controls'
import type { PdfBrand } from '@/api/render'
import { duration } from '@/components/report/util'
import { PdfFrame } from './PdfFrame'

// Times are in UTC and say so: the PDF is rendered on the server, not in the reader's time zone.
const utc = (iso: string | null, options: Intl.DateTimeFormatOptions) =>
  iso ? new Date(iso).toLocaleString('en-GB', { timeZone: 'UTC', ...options }) : ''
const dayOf = (iso: string | null) => utc(iso, { day: 'numeric', month: 'long', year: 'numeric' })
const shortDay = (iso: string | null) =>
  utc(iso, { day: 'numeric', month: 'short', year: 'numeric' })
const timeOf = (iso: string | null) => utc(iso, { hour: '2-digit', minute: '2-digit' })

const TH = 'border-b border-line py-1.5 pr-3 text-left text-xs font-semibold text-muted'
const TD = 'py-1.5 pr-3 align-top'
const ROW = 'break-inside-avoid border-line [&:not(:first-child)>td]:border-t'

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-muted">{label}</dt>
      <dd className="mt-0.5 font-medium">{children}</dd>
    </div>
  )
}

function Summary({ v }: { v: ControlsView }) {
  return (
    <table aria-label="By control" className="w-full border-collapse text-[0.8125rem]">
      <thead>
        <tr>
          <th className={TH}>Control</th>
          <th className={TH}>Name</th>
          <th className={TH}>Open</th>
          <th className={TH}>Fixed in {v.window_days} days</th>
        </tr>
      </thead>
      <tbody>
        {v.controls.map((c) => (
          <tr key={c.id} className={ROW}>
            <td className={`${TD} font-mono text-xs whitespace-nowrap`}>{c.id}</td>
            <td className={TD}>{c.name}</td>
            <td className={`${TD} font-mono`}>{c.open}</td>
            <td className={`${TD} font-mono`}>{c.fixed}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function Checks({ runs }: { runs: ControlRun[] }) {
  return (
    <table className="mt-2 w-full border-collapse text-[0.8125rem]">
      <thead>
        <tr>
          <th className={TH}>Check</th>
          <th className={TH}>Started (UTC)</th>
          <th className={TH}>Took</th>
          <th className={TH}>What it saw</th>
        </tr>
      </thead>
      <tbody>
        {runs.map((r) => (
          <tr key={r.kind} className={ROW}>
            <td className={TD}>{r.label}</td>
            <td className={`${TD} font-mono text-xs whitespace-nowrap`}>
              {shortDay(r.started_at)} {timeOf(r.started_at)}
            </td>
            <td className={`${TD} font-mono text-xs whitespace-nowrap`}>
              {duration(r.duration_s)}
            </td>
            <td className={`${TD} text-muted`}>{r.note}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function Findings({ c, days }: { c: ControlRow; days: number }) {
  if (c.findings.length === 0)
    return (
      <p className="mt-2 text-[0.8125rem] text-muted">
        No open findings, and none fixed in the {days} days before this report.
      </p>
    )
  return (
    <table className="mt-2 w-full border-collapse text-[0.8125rem]">
      <thead>
        <tr>
          <th className={TH}>Code</th>
          <th className={TH}>Finding</th>
          <th className={TH}>Status</th>
          <th className={TH}>First seen</th>
          <th className={TH}>Fixed</th>
        </tr>
      </thead>
      <tbody>
        {c.findings.map((f) => (
          <tr key={`${f.status}-${f.id}`} className={ROW}>
            <td className={`${TD} font-mono text-xs whitespace-nowrap`}>{f.code}</td>
            <td className={TD}>{f.title}</td>
            <td className={`${TD} capitalize`}>{f.status}</td>
            <td className={`${TD} whitespace-nowrap`}>{shortDay(f.first_seen)}</td>
            <td className={`${TD} whitespace-nowrap`}>{shortDay(f.fixed_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function Control({ c, v }: { c: ControlRow; v: ControlsView }) {
  const runs = c.checks
    .map((ch) => v.runs.find((r) => r.kind === ch.kind))
    .filter((r): r is ControlRun => r !== undefined)
  return (
    <section className="border-t border-line pt-5" data-control={c.id}>
      <h2 className="break-after-avoid text-base">
        <span className="font-mono">{c.id}</span> {c.name}
      </h2>
      <p className="break-after-avoid text-xs text-muted">{c.family}</p>
      <h3 className="mt-3 break-after-avoid text-sm">Checks that ran</h3>
      <Checks runs={runs} />
      <h3 className="mt-4 break-after-avoid text-sm">Findings</h3>
      <Findings c={c} days={v.window_days} />
      {c.cwe.length > 0 && (
        <p className="mt-3 text-[0.8125rem]">
          <span className="text-muted">Weakness classes the checks look for: </span>
          {c.cwe.map((w) => `CWE-${w.id} ${w.name}`).join('; ')}
        </p>
      )}
    </section>
  )
}

export function ControlsPack({ v, brand }: { v: ControlsView; brand: PdfBrand }) {
  const day = dayOf(v.started_at ?? v.finished_at)
  const site = v.app.host || v.app.name
  return (
    <PdfFrame
      brand={brand}
      kind="Evidence pack"
      footer={[v.report_id, site, day].filter(Boolean).join(' · ')}
    >
      <h1 className="text-[1.75rem] leading-tight">Evidence pack</h1>
      <p className="mt-2 text-base">
        {v.app.host ? <span className="font-mono">{v.app.host}</span> : v.app.name}
        {v.app.host && v.app.name && v.app.name !== v.app.host && (
          <span className="text-muted"> · {v.app.name}</span>
        )}
      </p>
      <dl className="mt-5 flex gap-x-12 text-[0.8125rem]">
        <Fact label="Checked on">{day || 'Not finished'}</Fact>
        <Fact label="Report">
          <span className="font-mono">{v.report_id}</span>
        </Fact>
        <Fact label="Lists">
          {v.title} · {v.cwe_title} {v.cwe_version}
        </Fact>
      </dl>
      <p className="mt-6 max-w-[78ch]">
        What was checked and what was found, sorted by {v.title} control. A finding is listed under
        every control its kind is labelled with.
      </p>
      <div className="mt-6">
        <Summary v={v} />
      </div>
      <div className="mt-8 grid gap-6">
        {v.controls.map((c) => (
          <Control key={c.id} c={c} v={v} />
        ))}
      </div>
    </PdfFrame>
  )
}
