// SF code labels in the report, as small neutral mono chips that explain themselves on hover and
// focus. CodeChip is one code: its tooltip has the code's title, one sentence on what it means and
// "More about this code" (the docs page Issue codes, at that code's anchor). The chip links to the
// same anchor, but a plain click (or Enter) opens the code panel (codes/CodeSheet) with the full
// guide instead, or with `onOpen` the row's own issue panel, so the two never stack; ctrl/cmd-click
// still opens the docs page. RangeChip is a subgroup's range
// ("SF-SPD-300–399"): what the range is for, and a link to that range on the docs page. OwaspChip
// is an OWASP Top 10 category ("OWASP A05"): its tooltip names the category and edition (and the
// CWEs when given), and the chip opens the category's page on owasp.org. AttackChip is a MITRE
// ATT&CK technique ("T1098.004"): its tooltip names it, and the chip opens its page on
// attack.mitre.org. CweChip is a CWE weakness class ("CWE-319"): its tooltip names it and the chip
// opens its page on cwe.mitre.org. NistChip is a NIST SP 800-53 control ("NIST SC-8"): its tooltip
// names it and its family. CodeTip is the same words
// on a code inside something that's already a button, which can't hold a link.
// Uses: react-router, ui/tooltip, codes/CodeSheet, lib/issueCodes. Used by: report (Subgroup, FindingRow,
// FindingBody, FixFirst, BuiltIn, Changes, Overview, ReportBottom), IssueLine, IssueSheet,
// pages/issues/IssuePage, pages/monitoring (ThreatRow), pages/docs/IssueCodesArticle.
import { useRef, useState } from 'react'
import { Link } from 'react-router'
import { CodeSheet } from '@/components/codes/CodeSheet'
import { Tooltip } from '@/components/ui/tooltip'
import {
  ATTACK_TITLE,
  ATTACK_VERSION,
  attackInfo,
  codeHref,
  codeInfo,
  CWE_TITLE,
  CWE_VERSION,
  cweInfo,
  ISSUE_CODES_PAGE,
  NIST_TITLE,
  nistInfo,
  OWASP_TITLE,
  owaspInfo,
  owaspLabel,
  rangeId,
} from '@/lib/issueCodes'
import { cn } from '@/lib/utils'

const CHIP =
  'inline-flex h-5 shrink-0 items-center rounded-sm border border-line bg-raised px-1.5 font-mono text-[0.7188rem] font-medium whitespace-nowrap text-muted no-underline hover:border-muted hover:text-fg'
const MORE = 'mt-1.5 inline-block font-medium text-fg underline underline-offset-2'

/** The text of a range chip's tooltip. */
export function rangeTip(name: string): string {
  return `Issue codes for ${name}: every issue here has a code from this range, so you can look it up or tell an AI agent which one you mean.`
}

/** The docs address of a range label like "SF-SPD-300–399". */
export function rangeHref(range: string): string {
  const m = /^SF-([A-Z]+)-(\d{3})/.exec(range)
  return m ? `${ISSUE_CODES_PAGE}#${rangeId(m[1], Number(m[2]))}` : ISSUE_CODES_PAGE
}

export function RangeChip({
  range,
  name,
  className,
}: {
  range: string
  name: string
  className?: string
}) {
  return (
    <Tooltip
      content={
        <>
          {rangeTip(name)}
          <br />
          <Link to={rangeHref(range)} className={MORE}>
            More about these codes
          </Link>
        </>
      }
    >
      <Link to={rangeHref(range)} className={cn(CHIP, className)} data-code-range>
        {range}
      </Link>
    </Tooltip>
  )
}

/** What a code's tooltip says: its name and one sentence, also for a code we don't know. */
function CodeWords({ code }: { code: string }) {
  const info = codeInfo(code)
  return (
    <>
      <b className="font-semibold">
        {code} · {info?.name ?? 'SecFlash code'}
      </b>
      <br />
      {info?.meaning ?? 'A SecFlash issue code: the same in every report, issue and MCP answer.'}
    </>
  )
}

/** A code inside a button: it explains itself on hover, and the click stays the button's. */
export function CodeTip({ code, className }: { code: string; className?: string }) {
  return (
    <Tooltip className="max-w-80" content={<CodeWords code={code} />}>
      <span className={className}>{code}</span>
    </Tooltip>
  )
}

export function CodeChip({
  code,
  className,
  onOpen,
}: {
  code: string
  className?: string
  /** On an issue row: a click opens the row's panel instead of the code panel. */
  onOpen?: () => void
}) {
  const [open, setOpen] = useState(false)
  const chip = useRef<HTMLAnchorElement>(null)
  return (
    <>
      <Tooltip
        className="max-w-80"
        content={
          <>
            <CodeWords code={code} />
            <br />
            <Link to={codeHref(code)} className={MORE}>
              More about this code
            </Link>
          </>
        }
      >
        <Link
          ref={chip}
          to={codeHref(code)}
          className={cn(CHIP, className)}
          data-code-chip
          aria-haspopup="dialog"
          onClick={(e) => {
            e.stopPropagation()
            // A plain click opens the panel; ctrl/cmd/shift-click still opens the docs page.
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return
            e.preventDefault()
            if (onOpen) onOpen()
            else setOpen(true)
          }}
        >
          {code}
        </Link>
      </Tooltip>
      {!onOpen && <CodeSheet code={code} open={open} onOpenChange={setOpen} returnFocus={chip} />}
    </>
  )
}

/** The small print of an ATT&CK chip's tooltip. */
export const ATTACK_TIP = `A technique from ${ATTACK_TITLE} ${ATTACK_VERSION}, the public list of how attackers work, that this would serve or shows signs of. A label, not proof of an attack.`

export function AttackChip({ id, className }: { id: string; className?: string }) {
  const t = attackInfo(id)
  if (!t) return null
  return (
    <Tooltip
      className="max-w-80"
      content={
        <>
          <b className="font-semibold">
            {t.id} {t.name}
          </b>
          <span className="mt-1.5 block text-xs opacity-75">{ATTACK_TIP}</span>
          <a href={t.url} target="_blank" rel="noopener noreferrer" className={MORE}>
            On attack.mitre.org
          </a>
        </>
      }
    >
      <a
        href={t.url}
        target="_blank"
        rel="noopener noreferrer"
        className={cn(CHIP, className)}
        data-attack-chip
        aria-label={`ATT&CK ${t.id} ${t.name}`}
        onClick={(e) => e.stopPropagation()}
      >
        ATT&amp;CK {t.id}
      </a>
    </Tooltip>
  )
}

/** The small print of an OWASP chip's tooltip, under what the category means. */
export function owaspTip(cwe: number[] = []): string {
  const cwes = cwe.length ? ` Closest CWE: ${cwe.map((n) => `CWE-${n}`).join(', ')}.` : ''
  return `Where this kind of finding sits in the ${OWASP_TITLE}, the best-known list of web app risks. A label, not an OWASP audit.${cwes}`
}

export function OwaspChip({
  id,
  cwe,
  className,
}: {
  id: string
  cwe?: number[]
  className?: string
}) {
  const cat = owaspInfo(id)
  if (!cat) return null
  return (
    <Tooltip
      className="max-w-80"
      content={
        <>
          <b className="font-semibold">{owaspLabel(cat)}</b>
          <br />
          {cat.about}
          <span className="mt-1.5 block text-xs opacity-75">{owaspTip(cwe)}</span>
          <a href={cat.url} target="_blank" rel="noopener noreferrer" className={MORE}>
            On owasp.org
          </a>
        </>
      }
    >
      <a
        href={cat.url}
        target="_blank"
        rel="noopener noreferrer"
        className={cn(CHIP, className)}
        data-owasp-chip
        aria-label={`OWASP ${owaspLabel(cat)}`}
        onClick={(e) => e.stopPropagation()}
      >
        OWASP {cat.id}
      </a>
    </Tooltip>
  )
}

/** The small print of a CWE chip's tooltip. */
export const CWE_TIP = `A weakness class from ${CWE_TITLE} ${CWE_VERSION}, the public list of software weakness types. It names the kind of weakness, not proof that it can be used.`

export function CweChip({ id, className }: { id: number; className?: string }) {
  const w = cweInfo(id)
  if (!w) return null
  return (
    <Tooltip
      className="max-w-80"
      content={
        <>
          <b className="font-semibold">
            CWE-{w.id} {w.name}
          </b>
          <span className="mt-1.5 block text-xs opacity-75">{CWE_TIP}</span>
          <a href={w.url} target="_blank" rel="noopener noreferrer" className={MORE}>
            On cwe.mitre.org
          </a>
        </>
      }
    >
      <a
        href={w.url}
        target="_blank"
        rel="noopener noreferrer"
        className={cn(CHIP, className)}
        data-cwe-chip
        aria-label={`CWE-${w.id} ${w.name}`}
        onClick={(e) => e.stopPropagation()}
      >
        CWE-{w.id}
      </a>
    </Tooltip>
  )
}

/** The small print of a NIST chip's tooltip. */
export const NIST_TIP = `A control from ${NIST_TITLE} that this kind of finding is evidence about. A label, not an assessment of the control.`

export function NistChip({ id, className }: { id: string; className?: string }) {
  const c = nistInfo(id)
  if (!c) return null
  return (
    <Tooltip
      className="max-w-80"
      content={
        <>
          <b className="font-semibold">
            {c.id} {c.name}
          </b>
          <br />
          {c.family}
          <span className="mt-1.5 block text-xs opacity-75">{NIST_TIP}</span>
        </>
      }
    >
      <span
        // No page to open, but keyboard users reach the tooltip.
        tabIndex={0}
        className={cn(CHIP, 'cursor-default', className)}
        data-nist-chip
        aria-label={`NIST SP 800-53 ${c.id} ${c.name}`}
      >
        NIST {c.id}
      </span>
    </Tooltip>
  )
}
