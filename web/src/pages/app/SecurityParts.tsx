// The building blocks of the Security page: a section in the report's subgroup look (heading, SF
// code range, open counts by severity on the right), the sticky jump list at the top (one chip per
// section with its open count, the section being read in the shared "on" look), the headers-seen
// card, and the line that says what the site content watch's last look did.
// Uses: lucide-react, report/util (severity names and dots), lib/scrollUnder, docs/useScrollSpy,
// ui/card, Ago, lib/results, lib/utils. Used by: SecurityPage, PrivacySection, CodeSection.
import type { ReactNode } from 'react'
import type { Finding } from '@/api/types'
import { Ago } from '@/components/Ago'
import { DOT, SEV, SEVS } from '@/components/report/util'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { useScrollSpy } from '@/pages/docs/useScrollSpy'
import type { SiteWatchData } from '@/lib/results'
import { scrollUnder } from '@/lib/scrollUnder'
import { cn } from '@/lib/utils'

/** What the site content watch's last look did. Says nothing about a list that isn't set up. */
export function SiteWatchNote({ at, data }: { at: string; data: SiteWatchData }) {
  const pages = data.pages ?? 0
  const unread = data.unread ?? 0
  return (
    <p className="text-xs text-muted" data-site-watch>
      Site content watch: {pages} {pages === 1 ? 'page' : 'pages'} read <Ago iso={at} />.
      {unread > 0 && ` ${unread} gave no answer.`}
      {data.list === 'ok' && ' Not on the list of malware addresses.'}
      {data.list === 'unread' && ' Couldn’t check the list of malware addresses.'}
    </p>
  )
}

/** Open issues per severity. */
export function countBySeverity(items: Finding[] | undefined) {
  const counts = { critical: 0, medium: 0, info: 0 }
  for (const f of items ?? []) {
    if (f.severity in counts) counts[f.severity as keyof typeof counts]++
  }
  return counts
}

function Counts({ items }: { items: Finding[] | undefined }) {
  if (!items) return null
  const counts = countBySeverity(items)
  if (items.length === 0) {
    return (
      <span className="inline-flex items-center gap-1.5">
        <span className={cn('size-2 rounded-full', DOT.ok)} />
        Nothing open
      </span>
    )
  }
  return (
    <>
      {SEVS.filter((k) => counts[k]).map((k) => (
        <span key={k} className="inline-flex items-center gap-1.5">
          <span className={cn('size-2 rounded-full', DOT[k])} />
          {counts[k]} {SEV[k].toLowerCase()}
        </span>
      ))}
    </>
  )
}

/** One section of the page; scroll-mt keeps its heading clear of the sticky jump list. */
export function SecuritySection({
  id,
  title,
  range,
  items,
  children,
}: {
  id: string
  title: string
  /** The SF codes it holds, as on the report ("SF-SEC-100–299"). */
  range: string
  /** Its open issues (after the search), for the counts. */
  items: Finding[] | undefined
  children: ReactNode
}) {
  return (
    <section
      id={id}
      aria-labelledby={`${id}-h`}
      tabIndex={-1}
      className="scroll-mt-20 space-y-3 outline-none"
    >
      <div className="flex items-center gap-2.5 border-b border-line pb-2.5">
        <h2 id={`${id}-h`} className="text-heading">
          {title}
        </h2>
        <span className="font-mono text-[0.7188rem] font-medium text-muted">{range}</span>
        <div className="ml-auto flex gap-3 text-[0.7812rem] text-muted">
          <Counts items={items} />
        </div>
      </div>
      {children}
    </section>
  )
}

/** A smaller heading inside a section (Headers seen, Scripts by company). */
export function SubHeading({ id, children }: { id?: string; children: ReactNode }) {
  return (
    <h3 id={id} className="scroll-mt-20 pt-3 text-[0.9375rem]">
      {children}
    </h3>
  )
}

/** The sticky jump list: a chip per section with its open count; the one being read is filled. */
export function JumpList({
  sections,
}: {
  sections: { id: string; label: string; open?: number }[]
}) {
  const active = useScrollSpy(
    sections.map((s) => s.id),
    120,
  )
  return (
    <nav
      aria-label="Security sections"
      data-security-jump
      data-no-print
      className="sticky top-(--sticky-top) z-20 border-b border-line bg-page py-2.5"
    >
      <ul className="flex flex-wrap gap-2">
        {sections.map((s) => (
          <li key={s.id}>
            <a
              href={`#${s.id}`}
              aria-current={s.id === active ? 'location' : undefined}
              onClick={(e) => {
                e.preventDefault()
                const el = document.getElementById(s.id)
                if (!el) return
                scrollUnder(el, document.querySelector<HTMLElement>('[data-security-jump]'), -12)
                el.focus({ preventScroll: true })
              }}
              className={cn(
                'inline-flex h-7 items-center gap-1.5 rounded-full px-3 text-[0.8125rem] font-medium no-underline',
                s.id === active
                  ? 'state-on'
                  : 'bg-chip text-fg hover:bg-chip-hover active:bg-active-press',
              )}
            >
              {s.label}
              {s.open !== undefined && (
                <span
                  className={cn(
                    'text-xs',
                    s.id === active ? 'font-medium text-muted' : 'text-muted',
                  )}
                >
                  {s.open}
                </span>
              )}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  )
}

export interface HeaderPage {
  url: string
  status: number
  final_url: string
  redirects: string[]
  headers: Record<string, string>
}

export function pagesOf(data: Record<string, unknown> | undefined): HeaderPage[] {
  const pages = data?.pages
  return Array.isArray(pages) ? (pages as HeaderPage[]) : []
}

export function HeadersCard({ page }: { page: HeaderPage }) {
  const rows = Object.entries(page.headers ?? {}).sort(([a], [b]) => a.localeCompare(b))
  return (
    <Card>
      <CardHeader>
        <CardTitle className="min-w-0 truncate font-mono text-xs font-medium">{page.url}</CardTitle>
        <span className="text-xs text-muted">HTTP {page.status}</span>
      </CardHeader>
      <CardBody className="space-y-4">
        {page.redirects.length > 0 && (
          <div>
            <div className="mb-1 text-xs text-muted">
              Redirects ({page.redirects.length}), ending at {page.final_url}
            </div>
            <ol className="space-y-0.5 font-mono text-xs">
              {page.redirects.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ol>
          </div>
        )}
        <table className="w-full text-left text-[0.8125rem]">
          <thead className="text-xs text-muted">
            <tr>
              <th className="w-72 pb-2 font-medium">Header</th>
              <th className="pb-2 font-medium">Value</th>
            </tr>
          </thead>
          <tbody className="font-mono">
            {rows.map(([k, v]) => (
              <tr key={k} className="border-t border-line align-top">
                <td className="py-1.5 pr-4 text-muted">{k}</td>
                <td className="py-1.5 break-all">{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </CardBody>
    </Card>
  )
}
