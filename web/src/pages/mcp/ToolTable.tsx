// ToolTable (MCP → Defaults): a reference table of every MCP tool, grouped, with what each preset
// does with it (the Allow / Ask first / Block icons, read-only), the danger zone (in no preset) and
// what never runs over MCP. It comes from the server's permission catalogue, so it never drifts
// from the real tools.
// Uses: hooks-mcp (useMcpCatalogue), ModeControl (ModeMark, MODES), skeletons, lucide-react.
// Used by: Defaults.
import { Lock, TriangleAlert } from 'lucide-react'
import { type McpMode, useMcpCatalogue } from '@/api/hooks-mcp'
import { CardSkeleton } from '@/components/skeletons'
import { MODES, ModeMark } from '@/pages/mcp/ModeControl'

function Legend() {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1 px-5 py-3 text-xs text-muted">
      {MODES.map(({ mode, tip, Icon }) => (
        <li key={mode} className="inline-flex items-center gap-1.5">
          <Icon className="size-3.5 text-fg" aria-hidden /> {tip}
        </li>
      ))}
    </ul>
  )
}

export function ToolTable() {
  const cat = useMcpCatalogue()
  if (cat.isLoading) return <CardSkeleton lines={6} />
  if (!cat.data) return <p className="px-5 py-3 text-sm text-muted">Could not load the tools.</p>
  const presets = cat.data.presets
  const cols = presets.length + 1
  return (
    <>
      <Legend />
      <table className="w-full text-sm">
        <thead>
          <tr className="border-y border-line text-left text-xs font-medium text-muted">
            <th className="px-5 py-2.5 font-medium">Tool</th>
            {presets.map((p) => (
              <th key={p.id} className="w-28 px-2 py-2.5 text-center font-medium">
                {p.label}
              </th>
            ))}
          </tr>
        </thead>
        {cat.data.groups.map((g) => (
          <tbody key={g.id}>
            <tr>
              <th
                colSpan={cols}
                scope="colgroup"
                className="px-5 pt-5 pb-1.5 text-left font-normal"
              >
                <span className="font-heading text-sm font-extrabold text-fg">{g.label}</span>
                <span className="ml-2 text-xs text-muted">{g.text}</span>
              </th>
            </tr>
            {g.tools.map((t) => (
              <tr key={t.name} className="border-b border-line last:border-b-0 hover:bg-raised">
                <td className="px-5 py-2.5">
                  <div className="font-mono text-xs text-fg">{t.name}</div>
                  <div className="text-xs text-muted">
                    {t.label}
                    {t.note && ` · ${t.note}`}
                  </div>
                </td>
                {presets.map((p) => (
                  <td key={p.id} className="px-2 py-2.5 text-center">
                    <ModeMark
                      mode={(p.modes[t.name] ?? 'block') as McpMode}
                      context={`${p.label}, ${t.name}`}
                    />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        ))}
        <tbody>
          <tr>
            <th colSpan={cols} scope="colgroup" className="px-5 pt-5 pb-1.5 text-left font-normal">
              <span className="inline-flex items-center gap-1.5 font-heading text-sm font-extrabold text-critical-text">
                <TriangleAlert className="size-3.5" aria-hidden /> Danger zone
              </span>
              <span className="ml-2 text-xs text-muted">
                In no preset. Off unless an admin switches it on for one token, in its Permissions.
              </span>
            </th>
          </tr>
          {cat.data.danger.map((d) => (
            <tr key={d.id} className="border-b border-line last:border-b-0">
              <td colSpan={cols} className="px-5 py-2.5">
                <div className="font-mono text-xs text-fg">{d.tools.join(', ')}</div>
                <div className="text-xs text-muted">
                  {d.label}: {d.text}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
        <tbody>
          <tr>
            <th colSpan={cols} scope="colgroup" className="px-5 pt-5 pb-1.5 text-left font-normal">
              <span className="inline-flex items-center gap-1.5 font-heading text-sm font-extrabold text-fg">
                <Lock className="size-3.5" aria-hidden /> Never over MCP
              </span>
              <span className="ml-2 text-xs text-muted">
                Stays in the dashboard, whatever a token allows.
              </span>
            </th>
          </tr>
          {cat.data.never.map((line) => (
            <tr key={line} className="border-b border-line last:border-b-0">
              <td colSpan={cols} className="px-5 py-2.5 text-xs text-muted">
                {line}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  )
}
