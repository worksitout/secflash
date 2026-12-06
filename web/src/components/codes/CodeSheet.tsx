// The code panel: a side sheet on the right with one SF code's full explanation (code, name, OWASP
// and ATT&CK chips, what it means, then CodeGuide: why, steps, stack examples with Copy, false alarms,
// references) and "Open in docs". The code chip opens it (open / onOpenChange); Esc, the X or a
// click on the backdrop closes it and focus goes back to the chip; Radix keeps it inside meanwhile.
// Uses: radix-ui, react-router, lucide-react, ui/dialog, CodeGuide, report/Codes (chips),
// lib/issueCodes. Used by: report/Codes (CodeChip).
import { BookOpen } from 'lucide-react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import type { RefObject, SyntheticEvent } from 'react'
import { Link } from 'react-router'
import { AttackChip, OwaspChip } from '@/components/report/Codes'
import { DialogCloseButton } from '@/components/ui/dialog'
import { codeHref, codeInfo } from '@/lib/issueCodes'
import { CodeGuide } from './CodeGuide'

// The sheet is portalled, but React events still bubble to the chip's row (which opens on click):
// stop them at the sheet.
const stop = (e: SyntheticEvent) => e.stopPropagation()

export function CodeSheet({
  code,
  open,
  onOpenChange,
  returnFocus,
}: {
  code: string
  open: boolean
  onOpenChange: (open: boolean) => void
  /** The chip that opened it: focus goes back there on close (there is no Radix Trigger). */
  returnFocus?: RefObject<HTMLElement | null>
}) {
  const c = codeInfo(code)
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay
          className="sf-dialog-overlay fixed inset-0 z-50 bg-overlay"
          onClick={stop}
        />
        <DialogPrimitive.Content
          className="sf-dialog-overlay fixed inset-y-0 right-0 z-50 flex w-full max-w-xl flex-col border-l border-line bg-card shadow-xl"
          aria-describedby={undefined}
          data-code-sheet={code}
          onClick={stop}
          onKeyDown={stop}
          onCloseAutoFocus={(e) => {
            if (!returnFocus?.current) return
            e.preventDefault()
            returnFocus.current.focus()
          }}
        >
          <header className="flex items-start gap-3 border-b border-line px-6 py-4">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <code className="font-mono text-[0.8125rem] font-medium text-muted">{code}</code>
                {c?.owasp.map((id) => (
                  <OwaspChip key={id} id={id} cwe={c.cwe} />
                ))}
                {c?.attack.map((id) => (
                  <AttackChip key={id} id={id} />
                ))}
              </div>
              <DialogPrimitive.Title className="mt-1 font-heading text-lg font-extrabold">
                {c?.name ?? 'SecFlash code'}
              </DialogPrimitive.Title>
            </div>
            <DialogCloseButton />
          </header>
          <div className="flex-1 overflow-y-auto px-6 py-5">
            {/* The meaning is often why's first sentence: that's said once, under Why. */}
            {!c?.why.startsWith(c.meaning) && (
              <p className="mb-6 text-sm leading-relaxed text-muted">
                {c?.meaning ??
                  'A SecFlash issue code: the same in every report, issue and MCP answer.'}
              </p>
            )}
            {c && <CodeGuide c={c} />}
          </div>
          <footer className="flex justify-end border-t border-line px-6 py-3">
            <DialogPrimitive.Close asChild>
              <Link
                to={codeHref(code)}
                className="inline-flex h-8 items-center gap-2 rounded-md border border-line bg-raised px-3 text-xs font-medium text-fg hover:border-muted hover:bg-hover"
              >
                <BookOpen className="size-4" aria-hidden />
                Open in docs
              </Link>
            </DialogPrimitive.Close>
          </footer>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
