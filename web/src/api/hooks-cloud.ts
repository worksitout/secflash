// React Query hooks for the hosting integrations: every provider with its newest result, and
// starting a check (a job; polled while one is running, and after a click until its result lands).
// Also what each app's repo uses, from its newest code scan, adding what an account holds as
// apps (Find your apps), and the Cloud page's four groups in one read.
// Uses: @tanstack/react-query, react, sonner, src/api (client, hooks, schema), lib/project.
// Used by: CloudPage, FindApps, RepoScanSection, TestPanel, Monitoring Overview.
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
import { toast } from 'sonner'
import { useProject } from '@/lib/project'
import { api, call } from './client'
import { useRefreshAll } from './hooks'
import type { components } from './schema'

export type CloudFinding = {
  check_id: string
  /** Its SF code (core/codes). */
  code: string
  severity: 'critical' | 'medium' | 'info'
  title: string
  location: string
  summary?: string
  fix?: string
  /** What findings of one kind share within an account (app/services/cloud_kinds); the page
   * lists one row per kind. Missing on a finding no code knows. */
  kind?: string
  /** The kind in a few words, without the item's name. */
  kind_name?: string
  /** What one of them is, in the plural ("functions"), or empty. */
  kind_unit?: string
  /** The Supabase project the kind's findings sit in ("supabase:Shop"), or empty. */
  kind_where?: string
}

export type RepoPartState = 'on' | 'off' | 'unavailable' | 'needs_permission'

/** One linked repo as the GitHub check read it. */
export type GithubRepo = {
  repo: string
  private: boolean
  branch: string
  parts: Record<
    | 'branch_protection'
    | 'dependabot_alerts'
    | 'dependabot_updates'
    | 'secret_scanning'
    | 'push_protection'
    | 'code_scanning',
    RepoPartState
  >
}

export type CloudProvider = {
  provider: string
  name: string
  /** False for GitHub: its check reads repo settings, not a hosting account. */
  hosting?: boolean
  connected: boolean
  status: string | null
  error: string
  checked_at: string | null
  findings: CloudFinding[]
  /** What people marked as expected, apart from findings. */
  expected?: CloudFinding[]
  /** Parts of the newest check that couldn't be read, with the permission each needs (empty
   * when it failed for another reason). */
  skipped?: { check: string; needs: string }[]
  /** What the check saw beyond its findings. GitHub: the linked repos. */
  data?: { repos?: GithubRepo[] }
  /** What the account holds that could be an app or a server here (Find your apps). */
  found?: FoundEntry[]
}

/** Something in a hosting account, as its check listed it, and whether SecFlash has it. */
export type FoundEntry = {
  kind: 'app' | 'server'
  name: string
  /** An app's address, or a server's IP. */
  address: string
  added: boolean
}

/** The Cloud page's four groups (setup files, containers, account settings, servers). */
export type CloudOverview = components['schemas']['CloudOverview']
export type GroupState = CloudOverview['servers']['state']
export type SetupPart = components['schemas']['SetupPart']
export type BaseImage = components['schemas']['BaseImage']
export type ImagePackage = components['schemas']['ImagePackage']
export type ServerSummary = components['schemas']['ServerRow']
export type RepoScan = components['schemas']['RepoScanOut']
export type FoundPick = components['schemas']['FoundPick']
export type FoundImported = components['schemas']['FoundImported']

const POLL_MS = 3000
// A check can wait its turn in the job queue behind a report, so give it more than a moment.
const WAIT_LIMIT_MS = 5 * 60_000

const busy = (rows?: CloudProvider[]) => rows?.some((r) => r.status === 'running') ?? false

const readCloud = async () => (await call(api.GET('/api/cloud'))) as unknown as CloudProvider[]

export const useCloud = () =>
  useQuery({
    queryKey: ['cloud'],
    queryFn: readCloud,
    refetchInterval: (q) => (busy(q.state.data) ? POLL_MS : false),
  })

/** The four groups with their state, count and rows. `stamp` is what the hosting accounts look
 * like right now (useCloud): when a check ends it changes, and the groups are read again, with
 * the old answer staying on screen meanwhile. */
export const useCloudOverview = (stamp = '') => {
  const { projectId } = useProject()
  return useQuery({
    queryKey: ['cloud-overview', projectId, stamp],
    queryFn: () =>
      call(
        api.GET('/api/cloud/overview', {
          params: { query: { project_id: projectId ?? undefined } },
        }),
      ),
    placeholderData: keepPreviousData,
  })
}

/** What useCloudOverview takes as its stamp. */
export const cloudStamp = (rows?: CloudProvider[]) =>
  (rows ?? []).map((r) => `${r.provider}:${r.status}:${r.checked_at}`).join('|')

export const useRepoScans = () => {
  const { projectId } = useProject()
  return useQuery({
    queryKey: ['repo-scans', projectId],
    queryFn: () =>
      call(
        api.GET('/api/cloud/repos', { params: { query: { project_id: projectId ?? undefined } } }),
      ),
  })
}

/** Starting a check only queues a job, so the status stays as it was for a while and useCloud sees
 * nothing to poll for. After `wait()` this keeps reading until the provider's checked_at moves, or
 * the time limit passes. The job sets checked_at when it ends, failed or not. */
export function useCloudCheckWait(row: CloudProvider) {
  const [from, setFrom] = useState<{ checkedAt: string | null } | null>(null)
  const waiting = from !== null && row.checked_at === from.checkedAt
  useQuery({
    queryKey: ['cloud'],
    queryFn: readCloud,
    enabled: waiting,
    refetchInterval: waiting ? POLL_MS : false,
    notifyOnChangeProps: [],
  })
  useEffect(() => {
    if (!waiting) return
    const limit = setTimeout(() => {
      setFrom(null)
      toast.info(`The ${row.name} check is still waiting. Reload in a while to see its result.`)
    }, WAIT_LIMIT_MS)
    return () => clearTimeout(limit)
  }, [waiting, row.name])
  return { waiting, wait: () => setFrom({ checkedAt: row.checked_at }) }
}

export function useRunCloudCheck() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (provider: string) =>
      call(api.POST('/api/cloud/{provider}/check', { params: { path: { provider } } })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['cloud'] }),
  })
}

/** Adds ticked addresses as apps (admins only). Each comes back with its new app or the reason it
 * wasn't added, so one refusal doesn't hide the others. Nothing is scanned. */
export function useImportFound() {
  const qc = useQueryClient()
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: ({ items, projectId }: { items: FoundPick[]; projectId?: number | null }) =>
      call(api.POST('/api/cloud/import', { body: { items, project_id: projectId ?? null } })),
    onSuccess: () => {
      refresh()
      void qc.invalidateQueries({ queryKey: ['cloud'] })
    },
  })
}

/** The provider's row once the check started at `since` has ended, or null if it takes too long. */
export async function waitForCloudCheck(
  provider: string,
  since: number,
): Promise<CloudProvider | null> {
  for (let i = 0; i < 40; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 1500))
    const rows = (await call(api.GET('/api/cloud'))) as unknown as CloudProvider[]
    const row = rows.find((r) => r.provider === provider)
    const ended = row?.status === 'done' || row?.status === 'failed'
    if (row && ended && row.checked_at && Date.parse(row.checked_at) >= since) return row
  }
  return null
}
