// ToolPermissions: what one MCP token may do with each tool, Allow / Ask first / Block, grouped
// (Read, Change, Run reports, Send messages) with a choice for the whole group, the Read only,
// Careful, Full access and Editor and installs presets, and a locked list of what never runs over MCP. The modes map
// to the API's scope (a preset when they match one) + modes. For a member's token (`member`),
// admin-only tools and parts say "admins only": they never run, whatever is set. A token's danger
// zone (`danger`, the DangerZone block) sits under the tools, above the never list.
// Uses: hooks-mcp (McpCatalogue, McpAccess, McpModes), ModeControl, ui/button, lucide-react.
// Used by: McpTab, McpAuthorizePage.
import { Lock } from 'lucide-react'
import type { ReactNode } from 'react'
import type { McpAccess, McpCatalogue, McpMode, McpModes, McpScope } from '@/api/hooks-mcp'
import { Button } from '@/components/ui/button'
import { ModeControl } from './ModeControl'

type PresetId = McpCatalogue['presets'][number]['id']

export function allTools(cat: McpCatalogue): string[] {
  return cat.groups.flatMap((g) => g.tools.map((t) => t.name))
}

/** Every tool's mode under a preset. */
export function presetModes(cat: McpCatalogue, id: PresetId): McpModes {
  return { ...(cat.presets.find((p) => p.id === id)?.modes ?? {}) } as McpModes
}

const sameModes = (a: McpModes, b: McpModes, names: string[]) =>
  names.every((n) => (a[n] ?? 'block') === (b[n] ?? 'block'))

/** The preset these modes equal, or custom. */
export function scopeOf(modes: McpModes, cat: McpCatalogue): McpScope {
  const names = allTools(cat)
  return cat.presets.find((p) => sameModes(modes, p.modes as McpModes, names))?.id ?? 'custom'
}

/** The API's form of the modes: a preset when they match one, else every tool's mode. */
export function accessOf(modes: McpModes, cat: McpCatalogue): McpAccess {
  const scope = scopeOf(modes, cat)
  if (scope !== 'custom') return { scope }
  return {
    scope,
    modes: Object.fromEntries(allTools(cat).map((n) => [n, modes[n] ?? 'block'])) as McpModes,
  }
}

function counts(modes: McpModes) {
  const vals = Object.values(modes)
  return {
    allow: vals.filter((m) => m === 'allow').length,
    ask: vals.filter((m) => m === 'ask').length,
  }
}

/** Plain words for a token's access in the list. */
export function accessText(scope: McpScope | string, modes: McpModes): string {
  if (scope === 'full') return 'Full access'
  if (scope === 'read') return 'Read only'
  if (scope === 'careful') return 'Careful'
  if (scope === 'checks') return 'Editor and installs'
  const { allow, ask } = counts(modes)
  return ask ? `Custom · ${allow} allowed · ${ask} ask first` : `Custom · ${allow} allowed`
}

export function ToolPermissions({
  catalogue,
  modes,
  onChange,
  member = false,
  danger,
}: {
  catalogue: McpCatalogue
  modes: McpModes
  onChange: (next: McpModes) => void
  /** The token belongs to a member: mark what only an admin's token runs. */
  member?: boolean
  /** The token's danger zone (DangerZone), shown under the tools, apart from them. */
  danger?: ReactNode
}) {
  const adminNote = (name: string): string => {
    if (!member) return ''
    if (catalogue.admin_tools.includes(name)) return 'admins only, never runs for this token'
    const part = catalogue.admin_parts[name]
    return part ? `${part} is admins only` : ''
  }
  const scope = scopeOf(modes, catalogue)
  const preset = catalogue.presets.find((p) => p.id === scope)
  const set = (names: string[], mode: McpMode) => {
    const next = { ...modes }
    for (const g of catalogue.groups)
      for (const t of g.tools)
        if (names.includes(t.name) && (mode !== 'ask' || t.can_ask)) next[t.name] = mode
    onChange(next)
  }
  const { allow, ask } = counts(modes)

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        {catalogue.presets.map((p) => (
          <Button
            key={p.id}
            type="button"
            size="sm"
            variant={scope === p.id ? 'default' : 'secondary'}
            aria-pressed={scope === p.id}
            onClick={() => onChange(presetModes(catalogue, p.id))}
          >
            {p.label}
          </Button>
        ))}
        <span className="text-xs text-muted">
          {preset
            ? preset.text
            : `Custom: ${allow} allowed, ${ask} ask first, ${allTools(catalogue).length - allow - ask} blocked.`}
        </span>
      </div>

      <div className="max-h-[48vh] space-y-5 overflow-y-auto pr-1">
        {catalogue.groups.map((g) => {
          const names = g.tools.map((t) => t.name)
          const shared = names.map((n) => modes[n] ?? 'block')
          const groupMode = shared.every((m) => m === shared[0]) ? shared[0] : null
          return (
            <fieldset key={g.id} className="border-t border-line pt-3">
              <legend className="sr-only">{g.label}</legend>
              <div className="mb-1 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <div className="text-sm font-medium" aria-hidden>
                    {g.label}
                  </div>
                  <p className="text-xs text-muted">{g.text}</p>
                </div>
                <ModeControl
                  label={`All ${g.label}`}
                  value={groupMode}
                  canAsk={g.tools.some((t) => t.can_ask)}
                  onChange={(m) => set(names, m)}
                />
              </div>
              <ul>
                {g.tools.map((t) => (
                  <li
                    key={t.name}
                    className="flex items-center justify-between gap-4 border-b border-line py-2 last:border-b-0"
                  >
                    <div className="min-w-0">
                      <div className="text-sm">{t.label}</div>
                      <div className="text-xs text-muted">
                        <span className="font-mono">{t.name}</span>
                        {t.note && <span> · {t.note}</span>}
                        {adminNote(t.name) && <span> · {adminNote(t.name)}</span>}
                      </div>
                    </div>
                    <ModeControl
                      label={t.name}
                      value={modes[t.name] ?? 'block'}
                      canAsk={t.can_ask}
                      onChange={(m) => set([t.name], m)}
                    />
                  </li>
                ))}
              </ul>
            </fieldset>
          )
        })}

        {danger}

        <section className="border-t border-line pt-3" aria-labelledby="mcp-never">
          <div id="mcp-never" className="mb-1.5 flex items-center gap-2 text-sm font-medium">
            <Lock className="size-4 text-muted" aria-hidden /> Never over MCP
          </div>
          <ul className="space-y-1">
            {catalogue.never.map((line) => (
              <li key={line} className="text-sm text-muted">
                {line}
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted">Blocked for every token, whatever is set here.</p>
        </section>
      </div>
    </div>
  )
}
