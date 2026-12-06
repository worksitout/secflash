// DangerZone: the three danger-zone switches of one MCP token (manage apps and servers, start
// attack-style checks, set keys), each off by default with one line on exactly what it allows, and
// the expiry the token must have while any is on (at most the catalogue's limit; the date it has
// may stay when it is near enough). Turning a switch on asks first. Admins only; for a token that
// can't hold them (an OAuth sign-in, a member's) the switches are locked and a line says why.
// Uses: hooks-mcp (McpCatalogue, McpDangerId), ConfirmDialog, ui/select, ui/input (Label),
// lib/utils, lucide-react. Used by: McpTab (the Permissions pop-up).
import { TriangleAlert } from 'lucide-react'
import { useState } from 'react'
import type { McpCatalogue, McpDangerId } from '@/api/hooks-mcp'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { cn, dateOnly } from '@/lib/utils'

const DAY = 24 * 3600_000
const CHOICES = [7, 30, 90]

/** Whether the token's own expiry date will do for the danger zone: set, ahead, near enough. */
export function expiryFits(expiresAt: string | null | undefined, maxDays: number): boolean {
  if (!expiresAt) return false
  const left = new Date(expiresAt).getTime() - Date.now()
  return left > 0 && left <= maxDays * DAY
}

function Switch({
  on,
  label,
  disabled,
  onToggle,
}: {
  on: boolean
  label: string
  disabled: boolean
  onToggle: () => void
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={on}
      aria-label={label}
      disabled={disabled}
      onClick={onToggle}
      className={cn(
        'relative h-6 w-11 shrink-0 cursor-pointer rounded-full border transition-colors disabled:cursor-default disabled:opacity-50',
        on ? 'border-critical bg-critical' : 'border-line bg-hover',
      )}
    >
      <span
        className={cn(
          'absolute top-0.5 left-0.5 size-4 rounded-full transition-transform',
          on ? 'translate-x-5 bg-card' : 'bg-muted',
        )}
      />
    </button>
  )
}

export function DangerZone({
  catalogue,
  tokenName,
  value,
  onChange,
  expiresAt,
  days,
  onDays,
  locked = '',
}: {
  catalogue: McpCatalogue
  tokenName: string
  /** The switches that are on. */
  value: McpDangerId[]
  onChange: (next: McpDangerId[]) => void
  /** The token's expiry date now (null: it never expires). */
  expiresAt: string | null | undefined
  /** Days from now the token will expire once saved; null keeps the date it has. */
  days: number | null
  onDays: (days: number | null) => void
  /** Why this token can't hold danger-zone permissions; empty when it can. */
  locked?: string
}) {
  const [asking, setAsking] = useState<McpCatalogue['danger'][number] | null>(null)
  const [open, setOpen] = useState(false)
  const max = catalogue.danger_max_days
  const keep = expiryFits(expiresAt, max)
  const any = value.length > 0
  const order = catalogue.danger.map((d) => d.id)

  const turnOn = (id: McpDangerId) => {
    onChange(order.filter((d) => d === id || value.includes(d)))
    if (days === null && !keep) onDays(catalogue.danger_default_days)
  }
  const options = [
    ...(keep ? [{ value: 'keep', label: `Keep ${dateOnly(expiresAt)}` }] : []),
    ...CHOICES.filter((d) => d <= max).map((d) => ({ value: String(d), label: `In ${d} days` })),
  ]

  return (
    <section
      aria-labelledby="mcp-danger"
      className="rounded-lg border border-critical-line bg-critical-surface px-4 py-3"
    >
      <h3
        id="mcp-danger"
        className="flex items-center gap-2 font-sans text-body font-medium text-critical-text"
      >
        <TriangleAlert className="size-4" aria-hidden /> Danger zone
      </h3>
      {locked && <p className="mt-1 text-meta text-muted">{locked}</p>}
      <ul className="mt-1">
        {catalogue.danger.map((d) => {
          const on = value.includes(d.id)
          return (
            <li
              key={d.id}
              className="flex items-center justify-between gap-4 border-b border-critical-line py-2.5 last:border-b-0"
            >
              <div className="min-w-0">
                <div className="text-body text-fg">{d.label}</div>
                <p className="text-meta text-muted">{d.text}</p>
              </div>
              <Switch
                on={on}
                label={d.label}
                disabled={!!locked && !on}
                onToggle={() => {
                  if (on) return onChange(value.filter((v) => v !== d.id))
                  setAsking(d)
                  setOpen(true)
                }}
              />
            </li>
          )
        })}
      </ul>
      <div className="flex items-center justify-between gap-4 border-t border-critical-line pt-3">
        <Label htmlFor="mcp-danger-expiry" className="text-fg">
          Token expires{any && <span className="text-critical-text"> (required)</span>}
        </Label>
        <Select
          id="mcp-danger-expiry"
          className="w-48"
          disabled={!any}
          value={!any ? '' : days === null ? (keep ? 'keep' : '') : String(days)}
          onValueChange={(v) => onDays(v === 'keep' ? null : Number(v))}
          placeholder={expiresAt ? dateOnly(expiresAt) : 'Never'}
          options={options}
        />
      </div>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={`Switch on “${asking?.label ?? ''}” for ${tokenName}?`}
        description={
          <>
            {asking?.text} Whatever holds this token can then do it without asking you. It applies
            once you save.
          </>
        }
        confirm="Switch on"
        onConfirm={() => {
          if (asking) turnOn(asking.id)
          setOpen(false)
        }}
      />
    </section>
  )
}
