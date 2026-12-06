// ThreatRow: one threat on the Watching tab, a serious hole that isn't on your stack, as a short
// row: severity, its id (a link to the advisory) with what kind of threat it is, its first
// sentence when that fits whole, when it was first seen, and its marks. Rows sit in one card,
// split by hairlines.
// Uses: Ago, report/Codes, ThreatTags, src/api/types.
// Used by: ThreatsPage.
import type { Threat } from '@/api/types'
import { Ago } from '@/components/Ago'
import { CodeChip } from '@/components/report/Codes'
import { SeverityTag, ThreatTags } from './ThreatTags'

export function ThreatRow({ t }: { t: Threat }) {
  return (
    <article aria-label={t.ref} className="flex items-start gap-3 px-5 py-4">
      <SeverityTag severity={t.severity} className="mt-0.5 shrink-0" />
      <div className="min-w-0 flex-1">
        <h3 className="font-sans text-sm font-semibold">
          <a href={t.link} target="_blank" rel="noreferrer" className="font-mono">
            {t.ref}
          </a>
          {t.kind_title && <span className="font-normal text-muted"> · {t.kind_title}</span>}
        </h3>
        {t.summary && <p className="mt-1 text-sm">{t.summary}</p>}
        <div className="mt-1 flex flex-wrap items-baseline gap-x-3 text-xs text-muted">
          <CodeChip code={t.code} />
          <span>
            Not on your stack · <Ago iso={t.first_seen_at} prefix="seen " />
          </span>
        </div>
      </div>
      <ThreatTags exploited={t.exploited} epss={t.epss_percent} noFix={false} />
    </article>
  )
}
