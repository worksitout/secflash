// The pop-up of one tool on the Protections page: what it is, where it stands (only when SecFlash
// knows: the reason it is off, or each app or repo behind a rolled-up state), the steps with
// copyable commands, what SecFlash does once it is on, the alternative, and the buttons: Check now
// (admins, where SecFlash can read the state), the provider's sign-up page and the tool's own site,
// both in a new tab.
// Uses: api/hooks-protections, AdminOnly (useIsAdmin), Ago, ui/button, ui/dialog,
// pages/servers/ProtectionSteps, toolParts, lucide-react, sonner. Used by: ProtectionsPage.
import { ExternalLink, Loader2, ShieldCheck } from 'lucide-react'
import { toast } from 'sonner'
import { type Tool, useCheckProtection } from '@/api/hooks-protections'
import { useIsAdmin } from '@/components/AdminOnly'
import { Ago } from '@/components/Ago'
import { Button } from '@/components/ui/button'
import { Dialog, DialogCloseButton, DialogContent, DialogTitle } from '@/components/ui/dialog'
import { ProtectionSteps } from '@/pages/servers/ProtectionSteps'
import { errorText } from '@/lib/utils'
import { COST, StateMark, ToolLogo } from './toolParts'

const NEW_TAB = { target: '_blank', rel: 'noopener noreferrer' } as const

function CheckNow({ tool }: { tool: Tool }) {
  const check = useCheckProtection()
  const busy = tool.checking || check.isPending
  return (
    <Button
      disabled={busy}
      onClick={() =>
        check.mutate(tool.id, {
          onSuccess: () => toast.success('Check started'),
          onError: (e) => toast.error(errorText(e)),
        })
      }
    >
      {busy ? <Loader2 className="animate-spin" aria-hidden /> : <ShieldCheck aria-hidden />}
      {busy ? 'Checking' : 'Check now'}
    </Button>
  )
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h3 className="text-sm font-semibold">{title}</h3>
      {children}
    </section>
  )
}

export function ToolDialog({
  tool,
  onClose,
  onOpen,
}: {
  tool: Tool
  onClose: () => void
  /** Opens another tool (the alternative) in this pop-up. */
  onOpen: (id: string) => void
}) {
  const admin = useIsAdmin()
  const facts = [tool.by, COST[tool.cost], tool.memory && `needs ${tool.memory} of memory`]
  const stands = tool.state && (tool.detail || tool.parts.length > 0)
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent
        hideClose
        aria-describedby={undefined}
        className="flex max-h-[min(88vh,48rem)] max-w-2xl flex-col gap-0 p-0"
      >
        <div className="flex items-center gap-3 border-b border-line px-6 py-4">
          <ToolLogo tool={tool} size="lg" />
          <div className="min-w-0 flex-1">
            <DialogTitle className="pr-0">{tool.name}</DialogTitle>
            <p className="text-meta text-muted">{facts.filter(Boolean).join(' · ')}</p>
          </div>
          <StateMark state={tool.state} label={tool.state_label} />
          <DialogCloseButton />
        </div>

        <div className="min-h-0 flex-1 space-y-5 overflow-y-auto px-6 py-5">
          <p className="text-body">{tool.what}</p>
          {stands && (
            <Section title="Where it stands">
              {tool.detail && <p className="mt-1 text-body text-muted">{tool.detail}</p>}
              {tool.parts.length > 0 && (
                <ul className="mt-2 divide-y divide-line rounded-md border border-line">
                  {tool.parts.map((part) => (
                    <li key={part.name} className="flex items-center gap-3 px-3 py-2">
                      <span className="min-w-0 flex-1 truncate font-mono text-table">
                        {part.name}
                      </span>
                      <StateMark state={part.state} />
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          )}
          <Section title="Set it up">
            <ProtectionSteps steps={tool.steps} />
          </Section>
          {tool.after && (
            <Section title="What SecFlash does">
              <p className="mt-1 text-body text-muted">{tool.after}</p>
            </Section>
          )}
          {tool.alternative && (
            <p className="text-body text-muted">
              Or use{' '}
              <button
                type="button"
                onClick={() => onOpen(tool.alternative!.id)}
                className="cursor-pointer font-medium text-fg underline underline-offset-2"
              >
                {tool.alternative.name}
              </button>{' '}
              instead. One of the two is enough.
            </p>
          )}
        </div>

        <div className="flex items-center gap-3 border-t border-line px-6 py-3">
          {tool.checkable && admin && <CheckNow tool={tool} />}
          {tool.account && (
            <Button asChild variant="secondary">
              <a href={tool.account.url} {...NEW_TAB} className="no-underline">
                {tool.account.label}
                <ExternalLink aria-hidden />
              </a>
            </Button>
          )}
          {tool.checked_at && (
            <Ago iso={tool.checked_at} prefix="Checked " className="text-meta text-muted" />
          )}
          <a href={tool.link.url} {...NEW_TAB} className="ml-auto text-body">
            {tool.link.label}
          </a>
        </div>
      </DialogContent>
    </Dialog>
  )
}
