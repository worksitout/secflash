// The AI tab of an app's Inventory: the AI SDKs, models, agent frameworks, agent tools and MCP
// servers the newest code scan found in the repo, with what is new since the code scan before, then
// the open issues about them (agent tools and agent config files, check prefix code.agent.).
// Agent tools carry a tag only where their code shows it: Personal data, Changes data, Money, Sends
// out, Reaches the internet.
// Uses: api/hooks-inventory-extras, api/hooks (useIssues), components (StatStrip, Logo, IssueList,
// EmptyState, QueryError, skeletons), lib/kinds, lucide-react. Used by: InventoryPage.
import { Blocks, Bot, type LucideIcon, Package, Plug, Sparkles, Wrench } from 'lucide-react'
import type { ReactNode } from 'react'
import { useIssues } from '@/api/hooks'
import {
  type AiInventory,
  type AiMcpServer,
  type AiModel,
  type AiPackage,
  type AiTool,
  useAiInventory,
} from '@/api/hooks-inventory-extras'
import { EmptyState } from '@/components/EmptyState'
import { IssueList } from '@/components/IssueList'
import { Logo } from '@/components/Logo'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { StatCell, StatStrip } from '@/components/StatStrip'
import { TONE_TILE } from '@/lib/kinds'
import { cn, dateOnly } from '@/lib/utils'
import { ROUTE_CHIP } from './InventoryRoutes'

const PLACE = 'shrink-0 font-mono text-meta text-muted'

function New({ on }: { on?: boolean }) {
  return on ? <span className={ROUTE_CHIP}>New</span> : null
}

function ToolTile() {
  return (
    <span
      data-testid="logo"
      className={cn(
        'inline-flex size-8 shrink-0 items-center justify-center rounded-md',
        TONE_TILE[5],
      )}
    >
      <Wrench className="size-4" aria-hidden />
    </span>
  )
}

function Section({
  title,
  icon: Icon,
  last,
  children,
}: {
  title: string
  icon: LucideIcon
  last?: boolean
  children: ReactNode
}) {
  return (
    <section
      role="listitem"
      aria-label={title}
      className={cn(
        'grid grid-cols-[13rem_minmax(0,1fr)] gap-x-6 px-5 py-3.5',
        !last && 'border-b border-line',
      )}
    >
      <h3 className="flex h-8 items-center gap-2.5 font-sans text-body font-medium text-muted">
        <Icon className="size-4" aria-hidden />
        {title}
      </h3>
      <ul className="grid gap-2">{children}</ul>
    </section>
  )
}

function usedIn(row: AiPackage): string {
  if (row.agents.length)
    return `${row.agents.length} agent${row.agents.length === 1 ? '' : 's'}: ${row.agents.join(', ')}, in ${row.file}`
  return row.files === 1 ? `Imported in ${row.file}` : `Imported in ${row.files} files`
}

function PackageRow({ row }: { row: AiPackage }) {
  return (
    <li className="flex min-w-0 items-center gap-3">
      <Logo name={row.maker} kind="ai" />
      <span className="min-w-0 flex-1 truncate">
        <span className="text-title font-medium">{row.label}</span>{' '}
        <span className="ml-2 font-mono text-xs text-muted">
          {row.package}
          {row.version ? ` ${row.version}` : ''}
        </span>{' '}
        <New on={row.new} />
      </span>
      <span className="shrink-0 text-meta text-muted">{usedIn(row)}</span>
    </li>
  )
}

function ModelRow({ row }: { row: AiModel }) {
  const what = row.env
    ? 'set when the app starts'
    : [row.maker, row.use].filter(Boolean).join(' · ')
  return (
    <li className="flex min-w-0 items-center gap-3">
      <Logo name={row.maker || undefined} kind="ai" />
      <span className="min-w-0 flex-1 truncate">
        <span className="font-mono text-table font-medium">{row.name}</span>{' '}
        <span className="ml-2 text-xs text-muted">{what}</span> <New on={row.new} />
      </span>
      <span className={PLACE}>
        {row.file}:{row.line}
      </span>
    </li>
  )
}

function ToolRow({ row }: { row: AiTool }) {
  return (
    <li className="flex min-w-0 items-center gap-3">
      <ToolTile />
      <span className="flex min-w-0 flex-1 items-center gap-2">
        <span className="font-mono text-table font-medium">{row.name}</span>
        {row.what && <span className="truncate text-xs text-muted">{row.what}</span>}
        {row.tags.map((t) => (
          <span key={t} className={ROUTE_CHIP}>
            {t}
          </span>
        ))}
        <New on={row.new} />
      </span>
      <span className={PLACE}>
        {row.file}:{row.line}
      </span>
    </li>
  )
}

function McpRow({ row }: { row: AiMcpServer }) {
  return (
    <li className="flex min-w-0 items-center gap-3">
      <Logo name={row.name} kind="ai" />
      <span className="min-w-0 flex-1 truncate">
        <span className="text-title font-medium">{row.name}</span>{' '}
        {row.package && (
          <span className="ml-2 font-mono text-xs text-muted">
            {row.package}
            {row.version ? ` ${row.version}` : ''}
          </span>
        )}{' '}
        <New on={row.new} />
      </span>
      <span className={PLACE}>{row.file}</span>
    </li>
  )
}

function List({ data }: { data: AiInventory }) {
  const parts: { title: string; icon: LucideIcon; rows: ReactNode[] }[] = [
    {
      title: 'AI SDKs',
      icon: Package,
      rows: data.sdks.map((r) => <PackageRow key={r.label} row={r} />),
    },
    {
      title: 'Models',
      icon: Sparkles,
      rows: data.models.map((r) => <ModelRow key={r.name} row={r} />),
    },
    {
      title: 'Agent frameworks',
      icon: Blocks,
      rows: data.frameworks.map((r) => <PackageRow key={r.label} row={r} />),
    },
    {
      title: 'Agent tools',
      icon: Wrench,
      rows: data.tools.map((r) => <ToolRow key={`${r.file}:${r.name}`} row={r} />),
    },
    {
      title: 'MCP servers',
      icon: Plug,
      rows: data.mcp.map((r) => <McpRow key={`${r.file}:${r.name}`} row={r} />),
    },
  ].filter((p) => p.rows.length > 0)
  return (
    <div role="list" aria-label="AI in the code" className="surface rounded-lg border border-line">
      {parts.map((p, i) => (
        <Section key={p.title} title={p.title} icon={p.icon} last={i === parts.length - 1}>
          {p.rows}
        </Section>
      ))}
    </div>
  )
}

export function InventoryAi({ appId }: { appId: number }) {
  const query = useAiInventory(appId)
  const issues = useIssues({ app_id: appId, check: ['code.agent.'] })
  if (query.isError) return <QueryError query={query} what="the AI list" />
  if (!query.data) return <CardSkeleton lines={6} />
  const data = query.data
  const total =
    data.sdks.length +
    data.models.length +
    data.frameworks.length +
    data.tools.length +
    data.mcp.length
  if (!data.read || total === 0)
    return (
      <EmptyState
        icon={Bot}
        title={data.read ? 'No AI found in the code' : 'No AI list yet'}
        text="A report with the code scan lists the AI SDKs, models, agent tools and MCP servers in the linked repo."
      />
    )
  const open = (issues.data?.items ?? []).filter((i) => i.severity !== 'ok')
  return (
    <div className="space-y-4">
      <p className="flex flex-wrap items-center gap-4 text-body">
        {data.repo && (
          <span>
            <span className="text-muted">From the code:</span>{' '}
            <span className="font-mono text-xs">{data.repo}</span>
            {data.commit && (
              <>
                {' '}
                at <span className="font-mono text-xs">{data.commit}</span>
              </>
            )}
            , {dateOnly(data.code_at)}
          </span>
        )}
        {data.compared && (
          <span>
            <span className="text-muted">New since the last scan:</span> {data.new}
          </span>
        )}
      </p>
      <StatStrip>
        <StatCell label="AI SDKs" value={data.sdks.length} severity={null} />
        <StatCell label="Models" value={data.models.length} severity={null} />
        <StatCell label="Agent frameworks" value={data.frameworks.length} severity={null} />
        <StatCell label="Agent tools" value={data.tools.length} severity={null} />
        <StatCell label="MCP servers" value={data.mcp.length} severity={null} />
      </StatStrip>
      <List data={data} />
      {open.length > 0 && (
        <>
          <h2 className="pt-4 text-heading">Issues</h2>
          <IssueList
            items={open}
            loading={issues.isLoading}
            query={issues}
            selectable={false}
            compact
            emptyText=""
          />
        </>
      )}
    </div>
  )
}
