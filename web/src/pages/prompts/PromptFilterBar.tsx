// The filter bar above the Agent prompts list: the search box, one dropdown menu per tag group
// (each value with the count it would show, a value that would show none greyed and off), the
// picked values with a remove button each, Clear filters, and the number of prompts shown.
// Uses: ui/dropdown-menu, ui/search, ClearFilters, promptFilters, lucide-react.
// Used by: AgentPromptsPage.
import { ChevronDown, X } from 'lucide-react'
import type { AgentPrompt } from '@/api/hooks-prompts'
import { ClearFilters } from '@/components/ClearFilters'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { SearchInput } from '@/components/ui/search'
import { cn } from '@/lib/utils'
import {
  DIM_LABEL,
  type Dim,
  type DimId,
  type Picked,
  type View,
  anyPicked,
  blankPicked,
  optionCount,
  valueName,
} from './promptFilters'

function Menu({
  dim,
  view,
  prompts,
  onPick,
}: {
  dim: Dim
  view: View
  prompts: AgentPrompt[]
  onPick: (dim: DimId, values: string[]) => void
}) {
  const picked = view.picked[dim.id]
  const two = dim.values.length > 9
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        className={cn(
          'inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-sm border bg-card pr-2 pl-3 text-table font-medium whitespace-nowrap hover:border-muted [&[data-state=open]>svg]:rotate-180',
          picked.length ? 'border-fg' : 'border-field-line',
        )}
      >
        {DIM_LABEL[dim.id]}
        {picked.length > 0 && (
          <span className="min-w-4.5 bg-fg px-1 text-center font-mono text-meta text-page">
            <span className="sr-only">, picked: </span>
            {picked.length}
          </span>
        )}
        <ChevronDown className="size-3.5 text-muted" aria-hidden />
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="start"
        aria-label={DIM_LABEL[dim.id]}
        className={cn(
          'max-h-96 overflow-y-auto',
          two ? 'grid w-[26rem] grid-cols-2 gap-x-1' : 'w-60',
        )}
      >
        {dim.values.map((v) => {
          const n = optionCount(prompts, view, dim.id, v)
          const on = picked.includes(v)
          return (
            <DropdownMenuCheckboxItem
              key={v}
              checked={on}
              disabled={n === 0 && !on}
              // Stays open, so several values can be picked in a row.
              onSelect={(e) => e.preventDefault()}
              onCheckedChange={() => {
                const next = on ? picked.filter((x) => x !== v) : [...picked, v]
                onPick(
                  dim.id,
                  dim.values.filter((x) => next.includes(x)),
                )
              }}
              className="text-table"
            >
              <span className="truncate">{valueName(dim.id, v)}</span>
              <span className="ml-auto pl-3 font-mono text-meta text-muted tabular-nums">{n}</span>
            </DropdownMenuCheckboxItem>
          )
        })}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function PromptFilterBar({
  dims,
  view,
  prompts,
  shown,
  onChange,
}: {
  dims: Dim[]
  view: View
  prompts: AgentPrompt[]
  /** How many prompts the list shows now. */
  shown: number
  onChange: (next: Partial<View>) => void
}) {
  const pick = (dim: DimId, values: string[]) =>
    onChange({ picked: { ...view.picked, [dim]: values } as Picked })
  const active = dims.flatMap((d) => view.picked[d.id].map((v) => [d, v] as const))
  return (
    <div
      role="toolbar"
      aria-label="Filters"
      className="mt-5 mb-5.5 flex flex-wrap items-center gap-2"
    >
      <SearchInput
        label="Search prompts"
        placeholder="Search prompts"
        value={view.q}
        onChange={(q) => onChange({ q })}
        className="w-64"
      />
      {dims.map((d) => (
        <Menu key={d.id} dim={d} view={view} prompts={prompts} onPick={pick} />
      ))}
      {active.length > 0 && (
        <>
          <span aria-hidden className="mx-1 h-5.5 w-px bg-line" />
          {active.map(([d, v]) => (
            <span
              key={`${d.id}:${v}`}
              className="inline-flex h-7.5 items-center gap-1.5 border border-line bg-card pr-0.5 pl-2.5 text-table"
            >
              <span className="text-muted">{DIM_LABEL[d.id]}</span>
              <span>{valueName(d.id, v)}</span>
              <button
                type="button"
                aria-label={`Remove ${DIM_LABEL[d.id]}: ${valueName(d.id, v)}`}
                onClick={() =>
                  pick(
                    d.id,
                    view.picked[d.id].filter((x) => x !== v),
                  )
                }
                className="grid size-6 cursor-pointer place-items-center text-muted hover:bg-active-hover hover:text-fg"
              >
                <X className="size-3.5" aria-hidden />
              </button>
            </span>
          ))}
          {anyPicked(view.picked) && (
            <ClearFilters onClick={() => onChange({ picked: blankPicked() })} />
          )}
        </>
      )}
      <span aria-live="polite" className="ml-auto pl-3 text-table whitespace-nowrap text-muted">
        <b className="font-semibold text-fg">{shown}</b> {shown === 1 ? 'prompt' : 'prompts'}
      </span>
    </div>
  )
}
