// SeverityBadge: a coloured dot plus the word (Critical, Medium, Info, OK). Never colour alone.
// PossibleBadge marks an issue the scanner isn't sure of. ExposureBadge marks a repo package hole
// as "Dev only" or "Also on the live site", and says whether the repo's own code imports it.
// Uses: src/api/types, src/lib/utils. Used by: IssueRow, IssueLine, Issue page, Security page,
// AppAccordion.
import type { Severity } from '@/api/types'
import { cn } from '@/lib/utils'

const LOOK: Record<Severity, { label: string; dot: string }> = {
  critical: { label: 'Critical', dot: 'bg-critical' },
  medium: { label: 'Medium', dot: 'bg-medium' },
  info: { label: 'Info', dot: 'bg-info' },
  ok: { label: 'OK', dot: 'bg-ok' },
}

export function severityOf(value: string): Severity {
  return value in LOOK ? (value as Severity) : 'info'
}

/** The severity's word: Critical, Medium, Info, OK. */
export const severityLabel = (value: string): string => LOOK[severityOf(value)].label

export function SeverityDot({ severity, className }: { severity: string; className?: string }) {
  return (
    <span
      aria-hidden
      data-testid="severity-dot"
      className={cn(
        'inline-block size-2 shrink-0 rounded-full',
        LOOK[severityOf(severity)].dot,
        className,
      )}
    />
  )
}

export function SeverityBadge({ severity, className }: { severity: string; className?: string }) {
  const sev = severityOf(severity)
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border border-line bg-raised px-2.5 py-0.5 text-xs font-medium',
        className,
      )}
    >
      <SeverityDot severity={sev} />
      {LOOK[sev].label}
    </span>
  )
}

/** The scanner itself isn't sure (a ZAP alert with low confidence sets evidence.possible). */
export function isPossible(evidence: Record<string, unknown> | undefined): boolean {
  return evidence?.possible === true
}

export function PossibleBadge({ className }: { className?: string }) {
  return (
    <span
      title="The scanner isn't sure about this one. Check it by hand before acting."
      className={cn(
        'inline-flex items-center rounded-full border border-dashed border-tag-line px-2.5 py-0.5 text-xs font-medium text-tag-text',
        className,
      )}
    >
      Possible
    </span>
  )
}

/** A repo package hole's reach, from the code scan: dev only, or also seen on the live site. */
export function exposureOf(evidence: Record<string, unknown> | undefined): string | null {
  if (evidence?.on_live_site === true) return 'Also on the live site'
  if (evidence?.dev_only === true) return 'Dev only'
  return null
}

/** Whether the repo's own code imports the package (evidence.code_use, from the code scan):
 * the short label and the sentence behind it. Null when the scan couldn't tell. */
export function codeUseOf(
  evidence: Record<string, unknown> | undefined,
): { label: string; title: string } | null {
  const files = Array.isArray(evidence?.imported_in) ? evidence.imported_in.join(', ') : ''
  switch (evidence?.code_use) {
    case 'imported': {
      const n = typeof evidence.imported_files === 'number' ? evidence.imported_files : 1
      const label = `Imported in ${n} file${n === 1 ? '' : 's'}`
      return { label, title: `Your code imports this package${files ? `: ${files}` : '.'}` }
    }
    case 'build':
      return {
        label: 'Only the build uses it',
        title:
          'Your code doesn’t import it. A package.json script or a tool’s config file uses it, so a hole in it is medium at most.',
      }
    case 'none':
      return evidence.indirect === true
        ? {
            label: 'Only through another package',
            title:
              'Nothing in your code imports it: another package brings it in. A hole in it is medium at most.',
          }
        : {
            label: 'Not imported by your code',
            title:
              'It is installed, but nothing in your code imports it. A hole in it is medium at most.',
          }
    default:
      return null
  }
}

const PILL =
  'inline-flex items-center rounded-full border border-tag-line px-2.5 py-0.5 text-xs font-medium text-tag-text'

export function ExposureBadge({
  evidence,
  className,
}: {
  evidence: Record<string, unknown> | undefined
  className?: string
}) {
  const label = exposureOf(evidence)
  const use = codeUseOf(evidence)
  if (!label && !use) return null
  return (
    <>
      {label && (
        <span
          title={
            label === 'Dev only'
              ? 'A development dependency: not part of what ships, so it ranks one step lower.'
              : 'The JavaScript check saw this same version on the live site, so it ranks one step higher.'
          }
          className={cn(PILL, className)}
        >
          {label}
        </span>
      )}
      {use && (
        <span title={use.title} className={cn(PILL, className)}>
          {use.label}
        </span>
      )}
    </>
  )
}
