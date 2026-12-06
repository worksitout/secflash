// CloudSections: the Cloud page's parts in its second sidebar (SectionNav), in three groups. Repo
// setup: CI workflows, Hosting config, Infrastructure files, Cron jobs (when a vercel.json schedules
// any), What the repos use and Not found. Containers: Dockerfiles and compose, Base images. Hosting:
// Hosting accounts and Servers, one entry each however many there are. Each entry shows what there
// is to fix (with the worst severity's dot), the ok mark, or the couldn't-check mark. The open
// part is drawn under its heading (CloudGroup), which says when it was read, its state and what
// couldn't be checked. A group with nothing to show (no repo, no Dockerfile) is one entry with its
// one line. The open part is in ?part=, and an open account in &account=; with none asked for the
// page opens on the first part with something to fix.
// Uses: hooks-cloud, SectionNav, SeverityBadge (SeverityDot), react-router, AccountList, CloudGroup, ContainerParts, CronJobs
// (cronCounts), RepoScanSection, ServersList, SetupParts. Used by: CloudPage.
import type { ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import type { CloudOverview, CloudProvider, GroupState } from '@/api/hooks-cloud'
import {
  type SectionGroup,
  type SectionItem,
  SectionLayout,
  SectionNav,
} from '@/components/SectionNav'
import { SeverityDot } from '@/components/SeverityBadge'
import { AccountDetail, AccountList, accountToFix } from './AccountList'
import { CloudGroup, type GroupHead } from './CloudGroup'
import {
  BaseImages,
  DockerfileIssues,
  containerCounts,
  filesState,
  imagesState,
} from './ContainerParts'
import { cronCounts } from './CronJobs'
import { RepoScanSection } from './RepoScanSection'
import { ServersList } from './ServersList'
import { CronFiles, SetupPartBody, filesFact } from './SetupParts'

interface Entry extends SectionItem {
  body: ReactNode
}

const TO_FIX = new Set(['critical', 'medium'])

/** An entry's mark from its state: what there is to fix, nothing, or couldn't check. */
function mark(state: GroupState, toFix = 0, worst = 'medium'): Partial<SectionItem> {
  if (state === 'issues' && toFix > 0)
    return { count: toFix, countLabel: 'to fix', severity: worst }
  if (state === 'not_checked') return { unchecked: true }
  if (state === 'clear') return { ok: true }
  return {}
}

const worstOf = (severities: string[]) => (severities.includes('critical') ? 'critical' : 'medium')

function repoEntries(
  group: CloudOverview['setup_files'],
  showApp: boolean,
  providers: CloudProvider[],
  pick: (id: string) => void,
): Entry[] {
  if (group.state === 'nothing')
    return [
      {
        id: 'setup',
        label: 'Setup files',
        body: <CloudGroup id="part-setup" title="Setup files in the repo" head={group} />,
      },
    ]
  const crons = cronCounts(group.parts)
  const hosting = group.parts.find((p) => p.id === 'hosting')
  const parts: Entry[] = group.parts.map((part) => ({
    id: part.id,
    label: part.name,
    ...mark(
      part.state,
      part.to_fix,
      worstOf(part.issues.filter((i) => TO_FIX.has(i.severity)).map((i) => i.severity)),
    ),
    body: (
      <CloudGroup
        id={`part-${part.id}`}
        title={part.name}
        head={part}
        fact={filesFact(part.files.length)}
      >
        <SetupPartBody
          part={part}
          showApp={showApp}
          onCrons={crons.jobs ? () => pick('crons') : undefined}
        />
      </CloudGroup>
    ),
  }))
  const cronHead: GroupHead = {
    state: crons.open ? 'issues' : 'clear',
    read_at: hosting?.read_at,
  }
  const cronEntry: Entry[] = crons.jobs
    ? [
        {
          id: 'crons',
          label: 'Cron jobs',
          ...(crons.open
            ? { count: crons.open, countLabel: 'with no secret check', severity: 'medium' }
            : { ok: true }),
          body: (
            <CloudGroup
              id="part-crons"
              title="Cron jobs"
              head={cronHead}
              fact={`${crons.jobs} job${crons.jobs === 1 ? '' : 's'}`}
              mark={
                crons.open ? (
                  <span className="inline-flex items-center gap-1.5 font-semibold whitespace-nowrap">
                    <SeverityDot severity="medium" />
                    {crons.open} with no secret check
                  </span>
                ) : undefined
              }
            >
              <CronFiles files={crons.files} showApp={showApp} />
            </CloudGroup>
          ),
        },
      ]
    : []
  return [
    ...parts,
    ...cronEntry,
    {
      id: 'uses',
      label: 'What the repos use',
      body: (
        <CloudGroup id="part-uses" title="What your repos use">
          <RepoScanSection providers={providers} only="uses" />
        </CloudGroup>
      ),
    },
    {
      id: 'not-found',
      label: 'Not found',
      body: (
        <CloudGroup id="part-not-found" title="Not found in your repos">
          <RepoScanSection providers={providers} only="gaps" />
        </CloudGroup>
      ),
    },
  ]
}

function containerEntries(group: CloudOverview['containers'], showApp: boolean): Entry[] {
  if (group.state === 'nothing')
    return [
      {
        id: 'containers',
        label: 'Containers',
        body: <CloudGroup id="part-containers" title="Containers" head={group} />,
      },
    ]
  const { inFiles, inImages, filesWorst } = containerCounts(group)
  const files = filesState(group)
  const images = imagesState(group)
  const imagesWorst = worstOf(group.images.map((i) => i.severity))
  return [
    {
      id: 'dockerfiles',
      label: 'Dockerfiles and compose',
      ...mark(files, inFiles, filesWorst),
      body: (
        <CloudGroup
          id="part-dockerfiles"
          title="Dockerfile and compose files"
          head={{ ...group, state: files, to_fix: inFiles, note: 'None in the repo.' }}
          fact={filesFact(group.files)}
        >
          <DockerfileIssues group={group} showApp={showApp} />
        </CloudGroup>
      ),
    },
    {
      id: 'base-images',
      label: 'Base images',
      ...mark(images, inImages, imagesWorst),
      body: (
        <CloudGroup
          id="part-base-images"
          title="Base images"
          head={{
            ...group,
            state: images,
            to_fix: inImages,
            note: 'No Dockerfile names an image to read.',
          }}
        >
          <BaseImages group={group} showApp={showApp} />
        </CloudGroup>
      ),
    },
  ]
}

export function CloudSections({
  overview,
  providers,
  showApp,
}: {
  overview: CloudOverview
  /** Every provider as /api/cloud lists it. */
  providers: CloudProvider[]
  showApp: boolean
}) {
  const [params, setParams] = useSearchParams()
  const { setup_files, containers, accounts, servers } = overview
  const hrefFor = (part: string, account?: string) => {
    const out = new URLSearchParams(params)
    out.set('part', part)
    if (account) out.set('account', account)
    else out.delete('account')
    return `?${out}`
  }
  const pick = (id: string) => setParams(new URLSearchParams(hrefFor(id).slice(1)))

  const connected = providers.filter((p) => p.connected)
  const openAccount = connected.find((p) => p.provider === params.get('account'))
  const accountsWorst = worstOf(
    connected.filter((p) => accountToFix(p).toFix > 0).map((p) => accountToFix(p).worst),
  )
  const serversEntry: Entry = {
    id: 'servers',
    label: 'Servers',
    ...mark(servers.state, servers.to_fix),
    body: <ServersList group={servers} />,
  }
  const accountsEntry: Entry = {
    id: 'accounts',
    label: 'Hosting accounts',
    ...mark(accounts.state, accounts.to_fix, accountsWorst),
    body: openAccount ? (
      <AccountDetail row={openAccount} back={hrefFor('accounts')} />
    ) : (
      <AccountList
        group={accounts}
        rows={providers}
        hrefOf={(provider) => hrefFor('accounts', provider)}
      />
    ),
  }
  const groups: (SectionGroup & { items: Entry[] })[] = [
    { label: 'Repo setup', items: repoEntries(setup_files, showApp, providers, pick) },
    { label: 'Containers', items: containerEntries(containers, showApp) },
    { label: 'Hosting', items: [accountsEntry, serversEntry] },
  ]
  const entries = groups.flatMap((g) => g.items)
  const asked = params.get('part') ?? (openAccount ? 'accounts' : null)
  const open =
    entries.find((e) => e.id === asked) ?? entries.find((e) => (e.count ?? 0) > 0) ?? entries[0]
  return (
    <SectionLayout
      nav={<SectionNav label="Cloud" groups={groups} active={open.id} onPick={pick} />}
    >
      {open.body}
    </SectionLayout>
  )
}
