// ExportMenu: an "Export" button in a page header that opens a menu of download links (CSV, JSON,
// Markdown), after any items the page adds itself (the report's PDFs and Print). Each file item is
// a plain link to an API export endpoint: the server answers with the file as an attachment, using
// the session cookie, so nothing is built in the browser. An added item is an action, a download
// link, or a busy line (a PDF being made); while `busy`, the button shows a spinner.
// exportUrl builds the file links with the page's filters (lists repeat their key).
// Uses: ui/dropdown-menu, ui/button, lucide-react. Used by: IssuesPage, LogsTab, ReportPage,
// ComparePage, report/PdfExport (ExportAction).
import { Download, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { cn } from '@/lib/utils'

type QueryValue = string | number | readonly string[] | null | undefined

/** `/api/...?a=1&b=x&b=y` for a download link; empty values are left out. */
export function exportUrl(path: string, query: Record<string, QueryValue>): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value === null || value === undefined || value === '') continue
    if (typeof value === 'string' || typeof value === 'number') params.append(key, String(value))
    else for (const v of value) params.append(key, v)
  }
  const qs = params.toString()
  return qs ? `${path}?${qs}` : path
}

/** A menu item the page adds: something to do (onSelect), a file to download (href), or a line
 * that only says what is going on (busy). */
export interface ExportAction {
  label: string
  /** Muted words at the right edge ("Download", "Being made"). */
  hint?: string
  onSelect?: () => void
  href?: string
  busy?: boolean
  /** A smaller follow-up to the item above it (Cancel, Make again). */
  quiet?: boolean
}

const Hint = ({ children }: { children: string }) => (
  <span className="ml-auto pl-4 text-xs text-muted">{children}</span>
)

function ActionItem({ a }: { a: ExportAction }) {
  const inner = (
    <>
      {a.busy && <Loader2 className="animate-spin text-muted" aria-hidden />}
      {a.label}
      {a.hint && <Hint>{a.hint}</Hint>}
    </>
  )
  const className = cn(a.quiet && 'pl-4 text-[0.8125rem] text-muted')
  if (a.href)
    return (
      <DropdownMenuItem asChild className={className}>
        <a href={a.href} download className="text-fg no-underline">
          {inner}
        </a>
      </DropdownMenuItem>
    )
  return (
    <DropdownMenuItem disabled={a.busy} onSelect={a.onSelect} className={className}>
      {inner}
    </DropdownMenuItem>
  )
}

export function ExportMenu({
  files,
  actions = [],
  busy = false,
  label = 'Export',
}: {
  /** One menu item per file: what it is ("CSV") and its download link. */
  files: { label: string; href: string }[]
  /** Items the page adds, listed first (the report's PDFs and Print). */
  actions?: ExportAction[]
  /** Something asked for here is being made (a PDF). */
  busy?: boolean
  label?: string
}) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="secondary" data-no-print>
          {busy ? <Loader2 className="animate-spin" aria-label="Making a PDF" /> : <Download />}{' '}
          {label}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className={actions.length ? 'min-w-64' : 'min-w-36'}>
        {actions.map((a) => (
          <ActionItem key={a.label} a={a} />
        ))}
        {files.map((f) => (
          <DropdownMenuItem key={f.label} asChild>
            <a href={f.href} download className="text-fg no-underline">
              {f.label}
            </a>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
