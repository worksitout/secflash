// ThreatPackageRow: one package to act on, as a short row: the worst severity, the package with
// its installed version and what kind of hole it is, one line for what to do with the command to
// copy, and its marks with counts. Clicking the row opens its panel: where the package is
// installed and its advisories as a list, worst first (ThreatAdvisories).
// Uses: lucide-react, react-router, CodeBlock (CopyButton), report/Codes, lib/utils, ThreatTags,
// ThreatAdvisories, threatText, src/api/types.
// Used by: ThreatsPage.
import { ChevronDown } from 'lucide-react'
import { useId, useState } from 'react'
import { Link } from 'react-router'
import type { ThreatPackage } from '@/api/types'
import { CopyButton } from '@/components/CodeBlock'
import { CodeChip } from '@/components/report/Codes'
import { cn } from '@/lib/utils'
import { ThreatAdvisories } from './ThreatAdvisories'
import { SeverityTag, ThreatTags } from './ThreatTags'
import { EXPOSURE_LABEL, advisories, isCommand, lasted, whatToDo } from './threatText'

function Where({ p }: { p: ThreatPackage }) {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1 text-sm text-muted">
      {p.where.map((w) => (
        <li key={`${w.source_type}-${w.source_id}-${w.version}`}>
          <Link to={w.href} className="text-fg">
            {w.source_name}
          </Link>{' '}
          <span className="font-mono text-[0.8125rem]">{w.version}</span>
          {' · '}
          {EXPOSURE_LABEL[w.exposure] ?? w.exposure}
        </li>
      ))}
    </ul>
  )
}

export function ThreatPackageRow({ p }: { p: ThreatPackage }) {
  const [open, setOpen] = useState(false)
  const panel = useId()
  const title = p.version ? `${p.name} ${p.version}` : p.name
  const since = p.view === 'fixed' ? p.fixed_at : p.exposed_since
  return (
    <article aria-label={title}>
      <div className="relative flex items-start gap-3 px-5 py-4 hover:bg-hover">
        <SeverityTag severity={p.severity} className="relative z-10 mt-0.5 shrink-0" />
        <div className="min-w-0 flex-1">
          <h3 className="font-sans text-sm font-semibold">
            <button
              type="button"
              aria-expanded={open}
              aria-controls={panel}
              onClick={() => setOpen(!open)}
              className="cursor-pointer text-left after:absolute after:inset-0"
            >
              <span className="font-mono">{title}</span>
              {p.kind_title && <span className="font-normal text-muted"> · {p.kind_title}</span>}
            </button>
          </h3>
          <p className="mt-1 text-sm">{whatToDo(p)}</p>
          {p.view !== 'fixed' && isCommand(p.fix) && (
            <div className="relative z-10 mt-1.5 flex items-center gap-3">
              <code className="min-w-0 truncate font-mono text-[0.8125rem]">{p.fix}</code>
              <CopyButton text={p.fix} />
            </div>
          )}
          {p.view !== 'fixed' && !isCommand(p.fix) && !p.malicious && p.fixed_version && (
            <p className="mt-1 text-sm text-muted">{p.fix}</p>
          )}
        </div>
        <div className="relative z-10 flex shrink-0 flex-col items-end gap-2">
          <ThreatTags
            counted
            exploited={p.exploited}
            epss={p.epss_percent}
            noFix={p.fixed_version ? p.no_fix : 0}
            mayAffect={p.may_affect}
          />
          <span className="pointer-events-none flex items-center gap-1 text-xs text-muted">
            {advisories(p.advisories)}
            <ChevronDown
              className={cn('size-4 transition-transform', open && 'rotate-180')}
              aria-hidden
            />
          </span>
        </div>
      </div>
      {open && (
        <div id={panel} className="space-y-3 border-t border-line bg-well px-5 py-4">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xs text-muted">
            <CodeChip code={p.code} />
            <span>{p.ecosystem}</span>
            {since && (
              <span>
                {p.view === 'fixed' ? `Fixed ${lasted(since)} ago` : `Exposed for ${lasted(since)}`}
              </span>
            )}
          </div>
          <Where p={p} />
          {p.fixes.length > 1 && (
            <ul className="space-y-1 text-sm">
              {p.fixes.slice(1).map((fix) => (
                <li key={fix} className={isCommand(fix) ? 'font-mono text-[0.8125rem]' : undefined}>
                  {fix}
                </li>
              ))}
            </ul>
          )}
          <ThreatAdvisories ecosystem={p.ecosystem} name={p.name} />
        </div>
      )}
    </article>
  )
}
