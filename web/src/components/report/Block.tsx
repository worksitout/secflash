// Small shared pieces of a finding's detail: Block (one titled block, on the card surface with a 1px
// border in print, flat in the panel, with an optional title-line control) and copy() (clipboard
// with a toast).
// Uses: sonner, src/lib/utils. Used by: report (FindingBody, Evidence).
import { toast } from 'sonner'
import { cn } from '@/lib/utils'

export async function copy(text: string, done: string) {
  try {
    await navigator.clipboard.writeText(text)
    toast.success(done)
  } catch {
    toast.error('Copy failed: the browser blocked the clipboard')
  }
}

/** One titled block of the body: card surface, 1px border, readable line length. */
export function Block({
  title,
  wide,
  flat,
  aside,
  children,
}: {
  title: string
  /** Spans both columns at 1280px and up. */
  wide?: boolean
  /** No box: the panel is already a surface, and a card never sits in a card. */
  flat?: boolean
  /** Extra controls on the block's title line (Copy, Show raw). */
  aside?: React.ReactNode
  children: React.ReactNode
}) {
  return (
    <section
      className={cn(
        'min-w-0 break-inside-avoid',
        !flat && 'rounded-md border border-line bg-card px-4 py-3.5',
        !flat && wide && 'xl:col-span-2',
      )}
    >
      <div className="mb-2 flex min-h-6 items-center gap-3">
        <h4 className="font-sans text-xs font-semibold tracking-[0.06em] text-muted uppercase">
          {title}
        </h4>
        {aside && (
          <div className="ml-auto flex items-center gap-1" data-no-print>
            {aside}
          </div>
        )}
      </div>
      <div className="leading-relaxed">{children}</div>
    </section>
  )
}
