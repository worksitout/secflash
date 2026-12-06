// RepoScanSection: what the code scans read in each app's repo, as two of the Cloud page's Repo
// setup parts (`only`), each under its own heading (CloudSections). "What the repos use": per app
// with a repo, a rail with the app, its repo and when it was read, beside the services found (each
// with its logo, kind and where it was seen, and Connected or a quiet Connect link where SecFlash
// has a card; the link only opens the card). A connected service whose account is on this page is
// a button: it opens that account's check in a pop-up (ProviderDialog), the same content as its
// card under Hosting accounts. An app with no repo gets the usual link to connect one. "Not found"
// is RepoGaps, or one line when no repo was read or nothing is missing.
// Uses: hooks-cloud, Ago, IntegrationsLink, Logo, ProviderDetail, QueryError, RepoGaps, RepoLink,
// skeletons, integrations/parts/IntegrationCard (ConnectionStatus), lib/utils.
// Used by: CloudSections.
import { ChevronRight } from 'lucide-react'
import { type CloudProvider, type RepoScan, useRepoScans } from '@/api/hooks-cloud'
import { Ago } from '@/components/Ago'
import { IntegrationsLink } from '@/components/IntegrationsLink'
import { Logo } from '@/components/Logo'
import { QueryError } from '@/components/QueryError'
import { RepoNotLinked } from '@/components/RepoLink'
import { CardSkeleton } from '@/components/skeletons'
import { Card } from '@/components/ui/card'
import { hostName } from '@/lib/repoHost'
import { cn } from '@/lib/utils'
import { ConnectionStatus } from '@/pages/integrations/parts/IntegrationCard'
import { ProviderDialog } from './ProviderDetail'
import { mergeGaps, RepoGaps } from './RepoGaps'

type Service = RepoScan['uses'][number]

// The rows reach 0.5rem past the words on both sides, so a button row's hover has room.
const ROW =
  'grid min-h-11 w-full grid-cols-[12rem_8rem_minmax(0,1fr)_auto] items-center gap-4 px-2 py-1.5'

/** The connected account behind a service the API calls connected, when this page has it. */
function accountOf(service: Service, providers: CloudProvider[]): CloudProvider | undefined {
  if (!service.connected || !service.integration) return undefined
  return providers.find((p) => p.connected && p.provider === service.integration)
}

function ServiceCells({ service }: { service: Service }) {
  return (
    <>
      <span className="flex min-w-0 items-center gap-3 text-body font-medium">
        <Logo name={service.name} size="sm" />
        <span className="truncate">{service.name}</span>
      </span>
      <span className="text-meta text-muted">{service.category}</span>
      <span className="truncate font-mono text-meta text-muted">{service.seen_in.join(', ')}</span>
    </>
  )
}

function ServiceRow({ service, account }: { service: Service; account?: CloudProvider }) {
  const { name, integration, connected } = service
  if (account)
    return (
      <li>
        <ProviderDialog row={account}>
          <button
            type="button"
            className={cn(
              ROW,
              'cursor-pointer text-left hover:bg-hover focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-focus',
            )}
          >
            <ServiceCells service={service} />
            <span className="flex items-center gap-2">
              <ConnectionStatus status="connected" />
              <ChevronRight aria-hidden className="size-4 text-muted" />
            </span>
          </button>
        </ProviderDialog>
      </li>
    )
  return (
    <li className={ROW}>
      <ServiceCells service={service} />
      {integration &&
        (connected ? (
          <ConnectionStatus status="connected" />
        ) : (
          <IntegrationsLink
            id={integration}
            aria-label={`Connect ${name}`}
            className="text-meta text-muted underline-offset-2 hover:text-fg hover:underline"
          >
            Connect
          </IntegrationsLink>
        ))}
    </li>
  )
}

function Uses({ scan, providers }: { scan: RepoScan; providers: CloudProvider[] }) {
  if (scan.state !== 'scanned')
    return (
      <p className="py-2.5 text-body text-muted">
        No code scan has read this repo yet. The next code scan fills this in.
      </p>
    )
  if (!scan.uses.length)
    return (
      <p className="py-2.5 text-body text-muted">We didn’t recognise a service in this repo.</p>
    )
  return (
    <ul aria-label={`${scan.app_name} uses`} className="-mx-2 divide-y divide-line">
      {scan.uses.map((s) => (
        <ServiceRow key={s.id} service={s} account={accountOf(s, providers)} />
      ))}
    </ul>
  )
}

/** One repo: who it is on the left, what it uses on the right. */
function RepoUses({ scan, providers }: { scan: RepoScan; providers: CloudProvider[] }) {
  return (
    <div
      role="region"
      aria-label={scan.app_name}
      className="grid grid-cols-[15rem_minmax(0,1fr)] gap-8 px-5 py-3"
    >
      <div className="min-w-0 py-2">
        <h4 className="truncate font-heading text-title font-extrabold">{scan.app_name}</h4>
        <p className="mt-1 flex min-w-0 items-center gap-2 font-mono text-meta text-muted">
          <Logo name={hostName(scan)} bare />
          <span className="truncate">{scan.repo}</span>
        </p>
        {scan.scanned_at && (
          <Ago iso={scan.scanned_at} prefix="Read " className="mt-1 block text-meta text-muted" />
        )}
      </div>
      <Uses scan={scan} providers={providers} />
    </div>
  )
}

export function RepoScanSection({
  providers,
  only,
}: {
  /** Every provider as /api/cloud lists it: a connected one's row opens its check. */
  providers: CloudProvider[]
  /** One of the two parts: what the repos use, or what wasn't found in them. */
  only: 'uses' | 'gaps'
}) {
  const scans = useRepoScans()
  if (scans.isLoading) return <CardSkeleton lines={3} />
  if (!scans.data) return <QueryError query={scans} what="repo scans" />
  if (!scans.data.length) return null
  const linked = scans.data.filter((s) => s.state !== 'no_repo')
  const unlinked = scans.data.filter((s) => s.state === 'no_repo')
  const scanned = linked.filter((s) => s.state === 'scanned')
  if (only === 'gaps') {
    if (!scanned.length)
      return <p className="text-body text-muted">No code scan has read a repo yet.</p>
    if (!mergeGaps(scanned).length)
      return <p className="text-body text-muted">Nothing we look for is missing.</p>
    return <RepoGaps scans={scanned} />
  }
  return (
    <div>
      {linked.length > 0 && (
        <Card className="divide-y divide-line">
          {linked.map((scan) => (
            <RepoUses key={scan.app_id} scan={scan} providers={providers} />
          ))}
        </Card>
      )}
      {unlinked.length > 0 && (
        <ul className="mt-3 flex flex-col gap-1 px-5">
          {unlinked.map((scan) => (
            <li key={scan.app_id} className="flex items-center gap-3 text-sm">
              <span>{scan.app_name}</span>
              <RepoNotLinked appId={scan.app_id} />
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
