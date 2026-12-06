// AgentPromptsPage (/agent-prompts, Resources in the sidebar): every prompt this install serves over
// MCP for people's own agents. A column of places (All prompts, each group with its count, the
// pen-test stages under the chain), the filter bar, and the list; a row opens the prompt in a large
// dialog. The pen-test chain is one entry that opens to its steps (always open in its own place and
// under a search); an open step's Previous / Next walk the chain, any other prompt's the list.
// The view (place, filters, search) and the open prompt live in the URL hash
// (#<prompt id>?g=..&t=..), so every view and prompt has its own link.
// Uses: api/hooks-prompts, PageHeader, QueryError, skeletons, promptFilters, PromptFilterBar,
// PromptList, PromptDialog, react-router, lib/utils. Used by: src/App.tsx.
import { useMemo, useState } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { type AgentPrompt, type PromptGroup, useAgentPrompts } from '@/api/hooks-prompts'
import { PageHeader } from '@/components/PageHeader'
import { QueryError, queryFailed } from '@/components/QueryError'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { cn } from '@/lib/utils'
import { PromptDialog } from './PromptDialog'
import { PromptFilterBar } from './PromptFilterBar'
import { GroupMark, PromptList } from './PromptList'
import {
  STAGES,
  type View,
  anyPicked,
  blankPicked,
  dimsOf,
  hashFor,
  isStep,
  placeCount,
  readHash,
  visible,
} from './promptFilters'

function Place({
  on,
  count,
  onClick,
  stage,
  children,
}: {
  on: boolean
  count: number
  onClick: () => void
  stage?: boolean
  children: React.ReactNode
}) {
  return (
    <li>
      <button
        type="button"
        aria-current={on || undefined}
        onClick={onClick}
        className={cn(
          'flex w-full cursor-pointer items-center gap-2.5 rounded-sm px-2.5 text-left',
          stage ? 'min-h-7 text-table' : 'min-h-8.5 text-body',
          on ? 'state-on' : 'hover:bg-active-hover',
          !on && count === 0 && 'text-muted',
        )}
      >
        {children}
        <span className="ml-auto font-mono text-meta font-normal text-muted tabular-nums">
          {count}
        </span>
      </button>
    </li>
  )
}

function Places({
  groups,
  prompts,
  view,
  go,
}: {
  groups: PromptGroup[]
  prompts: AgentPrompt[]
  view: View
  go: (group: string, stage: string) => void
}) {
  return (
    <nav
      aria-label="Groups"
      className="surface sticky top-[calc(var(--sticky-top)+1.5rem)] self-start rounded-lg border border-line p-2"
    >
      <ul className="space-y-0.5">
        <Place
          on={view.group === 'all'}
          count={placeCount(prompts, view, 'all', '')}
          onClick={() => go('all', '')}
        >
          <span className="truncate">All prompts</span>
        </Place>
        {groups.map((g) => (
          <PlaceGroup key={g.id} g={g} prompts={prompts} view={view} go={go} />
        ))}
      </ul>
    </nav>
  )
}

function PlaceGroup({
  g,
  prompts,
  view,
  go,
}: {
  g: PromptGroup
  prompts: AgentPrompt[]
  view: View
  go: (group: string, stage: string) => void
}) {
  return (
    <>
      <Place
        on={view.group === g.id && !view.stage}
        count={placeCount(prompts, view, g.id, '')}
        onClick={() => go(g.id, '')}
      >
        <GroupMark group={g.id} />
        <span className="truncate">{g.label}</span>
      </Place>
      {g.id === 'pentest' && (
        <li>
          <ol
            aria-label="Pen-test stages"
            className="my-0.5 mb-2 ml-5 space-y-0.5 border-l border-line pl-2"
          >
            {STAGES.map(([id, label]) => (
              <Place
                key={id}
                stage
                on={view.group === 'pentest' && view.stage === id}
                count={placeCount(prompts, view, 'pentest', id)}
                onClick={() => go('pentest', id)}
              >
                <span className="w-3 font-mono text-meta text-muted">{id}</span>
                <span className="truncate">{label}</span>
              </Place>
            ))}
          </ol>
        </li>
      )}
    </>
  )
}

export function AgentPromptsPage() {
  const query = useAgentPrompts()
  const { hash } = useLocation()
  const navigate = useNavigate()
  const prompts = useMemo(() => query.data?.prompts ?? [], [query.data])
  const groups = useMemo(() => query.data?.groups ?? [], [query.data])
  const dims = useMemo(() => dimsOf(prompts), [prompts])
  const view = useMemo(
    () =>
      readHash(
        hash,
        prompts,
        groups.map((g) => g.id),
        dims,
      ),
    [hash, prompts, groups, dims],
  )
  const list = useMemo(() => visible(prompts, view), [prompts, view])
  const open = prompts.find((p) => p.id === view.open) ?? null
  // Previous / Next: an open step walks the whole chain, any other prompt the list without the chain.
  const walk = useMemo(
    () => (open && isStep(open) ? prompts.filter(isStep) : list.filter((p) => !isStep(p))),
    [open, prompts, list],
  )
  const [chainShown, setChainShown] = useState(false)
  // A step opened from a link leaves the chain open behind it.
  if (open && isStep(open) && !chainShown) setChainShown(true)
  const chainFixed = view.group === 'pentest' || view.q.trim() !== ''
  const label = (id: string) => groups.find((g) => g.id === id)?.label ?? id

  const update = (next: Partial<View>) =>
    navigate({ hash: hashFor({ ...view, ...next }) }, { replace: true })
  const go = (group: string, stage: string) => update({ group, stage })

  const title = view.group === 'all' ? 'All prompts' : label(view.group)
  const stage = STAGES.find(([id]) => id === view.stage)

  return (
    <>
      <PageHeader title="Agent prompts" />
      {queryFailed(query) ? (
        <QueryError query={query} what="the agent prompts" />
      ) : query.isPending ? (
        <Skeleton className="h-96 w-full" />
      ) : (
        <div className="grid grid-cols-[14rem_minmax(0,1fr)] gap-8">
          <Places groups={groups} prompts={prompts} view={view} go={go} />
          <div className="min-w-0">
            <h2 className="flex items-center gap-3 text-heading">
              {view.group !== 'all' && <GroupMark group={view.group} big />}
              {title}
              {stage && (
                <span className="border-l border-line pl-3 font-sans text-title font-normal text-muted">
                  {stage[0]} {stage[1]}
                </span>
              )}
            </h2>
            <PromptFilterBar
              dims={dims}
              view={view}
              prompts={prompts}
              shown={list.length}
              onChange={update}
            />
            {list.length === 0 ? (
              <div className="surface rounded-md border border-line px-5 py-6">
                <p className="mb-3">
                  {view.q.trim()
                    ? `No prompt matches "${view.q.trim()}" with these filters.`
                    : 'No prompt matches these filters.'}
                </p>
                <div className="flex gap-2">
                  {anyPicked(view.picked) && (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => update({ picked: blankPicked() })}
                    >
                      Clear filters
                    </Button>
                  )}
                  {view.q.trim() && (
                    <Button variant="secondary" size="sm" onClick={() => update({ q: '' })}>
                      Clear search
                    </Button>
                  )}
                </div>
              </div>
            ) : (
              <PromptList
                prompts={list}
                groups={groups}
                grouped={view.group === 'all'}
                q={view.q}
                picked={view.picked}
                onOpen={(id) => update({ open: id })}
                chainOpen={chainFixed || chainShown}
                onToggleChain={chainFixed ? undefined : () => setChainShown(!chainShown)}
              />
            )}
          </div>
        </div>
      )}
      <PromptDialog
        prompt={open}
        list={walk}
        groupLabel={label}
        onOpen={(id) => update({ open: id })}
        onClose={() => update({ open: '' })}
      />
    </>
  )
}
