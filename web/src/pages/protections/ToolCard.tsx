// One card on the Protections page: logo, name, one short line of what it is, one sentence of what
// it does, the state when SecFlash knows it (nothing in that spot otherwise), then the cost, the
// memory it needs where that matters, and one alternative. The whole card is a button that opens
// the tool's pop-up. Flat: hover only changes the border.
// Uses: toolParts, api/hooks-protections (types). Used by: ProtectionsPage.
import type { Tool } from '@/api/hooks-protections'
import { COST, StateMark, ToolLogo } from './toolParts'

export function ToolCard({ tool, onOpen }: { tool: Tool; onOpen: () => void }) {
  return (
    <li className="list-none">
      <button
        type="button"
        onClick={onOpen}
        data-card={tool.id}
        className="surface flex h-full w-full cursor-pointer flex-col rounded-lg border border-line p-4 text-left hover:border-muted focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand"
      >
        <span className="flex min-w-0 items-center gap-3">
          <ToolLogo tool={tool} size="md" />
          <span className="min-w-0 font-heading text-title leading-snug font-extrabold">
            {tool.name}
          </span>
        </span>
        <span className="mt-3 text-meta text-muted">{tool.by}</span>
        <span className="mt-1 flex-1 text-body">{tool.sentence}</span>
        <StateMark state={tool.state} label={tool.state_label} className="mt-3" />
        <span className="mt-2 flex flex-wrap gap-x-3 gap-y-0.5 text-meta text-muted">
          <span>{COST[tool.cost]}</span>
          {tool.memory && <span>needs {tool.memory} of memory</span>}
          {tool.alternative && <span className="ml-auto">or {tool.alternative.name}</span>}
        </span>
      </button>
    </li>
  )
}
