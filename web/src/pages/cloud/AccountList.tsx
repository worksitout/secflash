// AccountList: the Cloud page's Hosting accounts part, one entry in its second sidebar however many
// accounts are connected. AccountList is the compact list: one row per connected account (logo,
// name, how many things to fix, when it was checked or that the last check failed), the ones with
// something to fix first, then a quiet "Connect an account" link (the Integrations pop-up on its
// Hosting and cloud category), then what the accounts hold that isn't in SecFlash yet (FindApps).
// A row opens that account (AccountDetail): a back arrow to the list, then its full card
// (ProviderDetail: when it was checked, Run check, why a check failed, what wasn't read, GitHub's
// repo settings, what's marked as expected, then the findings a page at a time) and what that
// account holds. Rows and the back arrow are links (?part=accounts&account=<id>), so an account
// can be linked to. With none connected the part is one line with the Connect link.
// Uses: hooks-cloud (types), CloudGroup, FindApps, findingKinds, IntegrationsLink, Logo, Ago,
// ProviderDetail, ui/card, lucide-react, react-router, lib/utils. Used by: CloudSections.
import { ArrowLeft, ChevronRight, TriangleAlert } from 'lucide-react'
import { Link } from 'react-router'
import type { CloudOverview, CloudProvider, GroupState } from '@/api/hooks-cloud'
import { Ago } from '@/components/Ago'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { Logo } from '@/components/Logo'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import { CloudGroup, StateMark } from './CloudGroup'
import { FindApps, foundRows } from './FindApps'
import { kindRows } from './findingKinds'
import { ProviderActions, ProviderBody } from './ProviderDetail'

const TO_FIX = new Set(['critical', 'medium'])
const COLS = 'grid grid-cols-[minmax(0,1fr)_8rem_10rem_1rem] items-center gap-4 px-5'
const QUIET_LINK = 'text-meta text-muted underline-offset-2 hover:text-fg hover:underline'

/** What one account has to fix, counted as its card lists it (findings of one kind are one row),
 * and the worst severity among them. */
export function accountToFix(row: CloudProvider) {
  const open = kindRows(row.findings).filter((r) => TO_FIX.has(r.severity))
  return {
    toFix: open.length,
    worst: open.some((r) => r.severity === 'critical') ? 'critical' : 'medium',
  }
}

function stateOf(row: CloudProvider, toFix: number): GroupState {
  if (toFix > 0) return 'issues'
  return row.status === 'done' || (row.status === 'running' && row.checked_at)
    ? 'clear'
    : 'not_checked'
}

/** Something to fix first, then a check that failed or never ran, then the clean ones. */
function sorted(rows: CloudProvider[]) {
  const rank = (r: CloudProvider) => {
    const { toFix } = accountToFix(r)
    if (toFix) return -toFix
    return stateOf(r, 0) === 'clear' ? 1 : 0
  }
  return [...rows].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name))
}

export function ProviderCard({ row }: { row: CloudProvider }) {
  return (
    <Card role="region" aria-label={row.name} className="overflow-hidden">
      <CardHeader>
        <span className="flex min-w-0 items-center gap-3">
          <Logo name={row.name} kind="hosting" />
          <CardTitle>{row.name}</CardTitle>
        </span>
        <ProviderActions row={row} />
      </CardHeader>
      <ProviderBody row={row} />
    </Card>
  )
}

function AccountRow({ row, to }: { row: CloudProvider; to: string }) {
  const { toFix } = accountToFix(row)
  return (
    <li>
      <Link
        to={to}
        className={cn(COLS, 'min-h-14 py-2.5 text-body text-fg no-underline hover:bg-hover')}
      >
        <span className="flex min-w-0 items-center gap-3">
          {/* The name follows, so the logo isn't read out too. */}
          <span aria-hidden className="contents">
            <Logo name={row.name} kind="hosting" size="sm" />
          </span>
          <span className="truncate font-medium">{row.name}</span>
        </span>
        <StateMark state={stateOf(row, toFix)} toFix={toFix} />
        <span className="text-meta text-muted">
          {row.status === 'failed' ? (
            <span className="inline-flex items-center gap-1.5">
              <TriangleAlert className="size-3.5 text-medium" aria-hidden />
              Last check failed
            </span>
          ) : row.checked_at ? (
            <Ago iso={row.checked_at} prefix="Checked " />
          ) : (
            'Not checked yet'
          )}
        </span>
        <ChevronRight className="size-4 text-muted" aria-hidden />
      </Link>
    </li>
  )
}

const connectLink = (
  <IntegrationsLink id="cloud" className={QUIET_LINK}>
    Connect an account
  </IntegrationsLink>
)

export function AccountList({
  group,
  rows,
  hrefOf,
}: {
  group: CloudOverview['accounts']
  /** Every provider as /api/cloud lists it: the connected ones are listed. */
  rows: CloudProvider[]
  /** The address that opens one account. */
  hrefOf: (provider: string) => string
}) {
  const connected = sorted(rows.filter((r) => r.connected))
  const found = foundRows(rows)
  return (
    <CloudGroup
      id="part-accounts"
      title="Hosting accounts"
      // Each row says when its own check failed, so the heading doesn't say it a second time.
      head={{ ...group, unchecked: [] }}
      readWord="Checked"
      aside={connectLink}
    >
      <Card className="overflow-hidden">
        <ul aria-label="Connected accounts" className="divide-y divide-line">
          {connected.map((row) => (
            <AccountRow key={row.provider} row={row} to={hrefOf(row.provider)} />
          ))}
        </ul>
      </Card>
      <p className="mt-3 px-5">{connectLink}</p>
      {found.length > 0 && (
        <div className="mt-8">
          <FindApps rows={found} />
        </div>
      )}
    </CloudGroup>
  )
}

export function AccountDetail({ row, back }: { row: CloudProvider; back: string }) {
  const found = foundRows([row])
  return (
    <div>
      <Link
        to={back}
        className="mb-4 inline-flex min-h-8 items-center gap-2 text-body text-muted no-underline hover:text-fg"
      >
        <ArrowLeft className="size-4" aria-hidden />
        Hosting accounts
      </Link>
      <ProviderCard row={row} />
      {found.length > 0 && (
        <div className="mt-8">
          <FindApps rows={found} />
        </div>
      )}
    </div>
  )
}
