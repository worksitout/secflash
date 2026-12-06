// React Query hooks for every endpoint the dashboard uses (queries and mutations). Lists follow
// the project picked in the sidebar switcher (lib/project); null means all projects.
// Uses: @tanstack/react-query, src/api/client.ts, lib/project. Used by: pages and components.
import {
  hashKey,
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'
import { useProject } from '@/lib/project'
import { isLiveStatus } from '@/lib/scanStatus'
import { api, call } from './client'
import type { ReportData } from './report'
import type { HomeData, AppSummary, SpeedData, TrendsData, UptimeData, UptimeDays } from './types'

// Still going: queued, running, or stopping after a cancel (lists keep polling).
const live = isLiveStatus

// --- auth ---------------------------------------------------------------------------------
export const useSetupState = () =>
  useQuery({ queryKey: ['setup'], queryFn: () => call(api.GET('/api/auth/setup')) })

export const useMe = () =>
  useQuery({
    queryKey: ['me'],
    queryFn: () => call(api.GET('/api/auth/me')),
    retry: false,
    staleTime: 60_000,
  })

export const useUsers = () =>
  useQuery({ queryKey: ['users'], queryFn: () => call(api.GET('/api/auth/users')) })

// --- apps --------------------------------------------------------------------------------
/** The apps of the picked project; with `archived`, only the archived ones (the Archived view). */
export const useApps = (archived = false) => {
  const { projectId } = useProject()
  return useQuery({
    queryKey: ['apps', { projectId, archived }],
    queryFn: () =>
      call(
        api.GET('/api/apps', {
          params: {
            query: { project_id: projectId ?? undefined, archived: archived || undefined },
          },
        }),
      ),
    // keep the "first scan" state fresh while any app was scanned only a moment ago
    refetchInterval: 15_000,
  })
}

export const useApp = (id: number) =>
  useQuery({
    queryKey: ['apps', id],
    queryFn: () => call(api.GET('/api/apps/{app_id}', { params: { path: { app_id: id } } })),
  })

export const useReExposure = (id: number) =>
  useQuery({
    queryKey: ['apps', id, 're'],
    queryFn: () => call(api.GET('/api/apps/{app_id}/re', { params: { path: { app_id: id } } })),
  })

export const useAppResults = (id: number) =>
  useQuery({
    queryKey: ['apps', id, 'results'],
    queryFn: () =>
      call(api.GET('/api/apps/{app_id}/results', { params: { path: { app_id: id } } })),
  })

// --- issues -------------------------------------------------------------------------------
export interface IssueFilters {
  app_id?: number
  severity?: string[]
  category?: string[]
  /** The checks that found them (page_visit, js_checks, ...). */
  source?: string[]
  /** check_id prefixes, like "domain." or "lookalike.". */
  check?: string[]
  /** OWASP Top 10 category ids, like "A05". */
  owasp?: string[]
  status?: string[]
  /** me, none (nobody) or a user id. */
  assignee?: string
  /** Confidence levels: proven, strong, plausible, weak (any of them). */
  confidence?: string[]
  q?: string
  /** Only issues first found in the last N hours. */
  within_hours?: number
  /** Only these issues (at most 200): the ones behind a line or box on the Visuals page. */
  ids?: number[]
  limit?: number
  /** Skip this many, for a paged list (the page before stays shown while the next loads). */
  offset?: number
}

export const useIssues = (f: IssueFilters = {}) => {
  const { projectId } = useProject()
  return useQuery({
    queryKey: ['issues', f, { projectId }],
    queryFn: () =>
      call(
        api.GET('/api/issues', {
          params: {
            query: {
              app_id: f.app_id,
              project_id: projectId ?? undefined,
              severity: f.severity,
              category: f.category,
              source: f.source,
              check: f.check,
              status: f.status ?? ['open'],
              q: f.q,
              within_hours: f.within_hours,
              id: f.ids,
              limit: f.limit,
              offset: f.offset,
            },
          },
        }),
      ),
    placeholderData: f.offset === undefined ? undefined : (prev) => prev,
  })
}

export const fetchIssue = (id: number) =>
  call(api.GET('/api/issues/{finding_id}', { params: { path: { finding_id: id } } }))

export const useIssue = (id: number) =>
  useQuery({ queryKey: ['issue', id], queryFn: () => fetchIssue(id) })

// --- scans --------------------------------------------------------------------------------
/** Scans-list filters the API applies (lib/scanFilters builds them from the URL). */
export interface ScanQuery {
  status?: string[]
  trigger?: string[]
  check?: string
  within_hours?: number
  /** Code scans a commit started: false leaves them out, true lists only them. */
  commit_code?: boolean
}

const withoutLimit = (key: unknown) => hashKey([{ ...(key as object), limit: undefined }])

export const useScans = (appId?: number, limit?: number, f: ScanQuery = {}) => {
  const { projectId } = useProject()
  const list = { appId, projectId, ...f }
  return useQuery({
    queryKey: ['scans', { ...list, limit }],
    queryFn: () =>
      call(
        api.GET('/api/scans', {
          params: {
            query: { app_id: appId, project_id: projectId ?? undefined, limit, ...f },
          },
        }),
      ),
    refetchInterval: (q) => (q.state.data?.some((s) => live(s.status)) ? 3000 : 15_000),
    // Load more keeps the list on screen; another app's or filter's rows never stand in for it.
    placeholderData: (prev, was) =>
      withoutLimit(was?.queryKey[1]) === withoutLimit(list) ? prev : undefined,
  })
}

export const useScan = (id: number, enabled = true) =>
  useQuery({
    enabled,
    queryKey: ['scan', id],
    queryFn: () => call(api.GET('/api/scans/{scan_id}', { params: { path: { scan_id: id } } })),
    // Stop on an error too (a 404 once the app is gone), or it polls every 2 s forever.
    refetchInterval: (q) =>
      q.state.status === 'error' || (q.state.data && !live(q.state.data.status)) ? false : 2000,
  })

export interface ActivityFilters {
  kinds?: string[]
  actor?: string
  /** Only what this person did (logged in, or through their MCP tokens). */
  user_id?: number
  app_id?: number
  q?: string
}

/** Everyone with an account, for the Logs "Person" filter. */
export const usePeople = () =>
  useQuery({ queryKey: ['people'], queryFn: () => call(api.GET('/api/events/people')) })

export const ACTIVITY_PAGE = LIST_ROWS.logs

/** The Logs list: events newest first, filtered, a page (the viewer's Rows choice, else ACTIVITY_PAGE) at a time; "Load more" asks for the
 * next page by offset (the API caps one answer at 500). */
export const useActivity = (f: ActivityFilters) => {
  const { projectId } = useProject()
  const size = usePageSize(ACTIVITY_PAGE)
  return useInfiniteQuery({
    queryKey: ['events', 'activity', f, { projectId, size }],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/events', {
          params: {
            query: {
              kind: f.kinds,
              actor: f.actor ? [f.actor] : undefined,
              user_id: f.user_id ? [f.user_id] : undefined,
              app_id: f.app_id,
              q: f.q || undefined,
              limit: size,
              offset: pageParam,
              project_id: projectId ?? undefined,
            },
          },
        }),
      ),
    getNextPageParam: (last, pages) =>
      last.length < size ? undefined : pages.reduce((n, p) => n + p.length, 0),
    placeholderData: (prev) => prev,
  })
}

export const useReport = (id: number) =>
  useQuery({
    queryKey: ['report', id],
    queryFn: async () =>
      (await call(
        api.GET('/api/reports/{scan_id}', { params: { path: { scan_id: id } } }),
      )) as unknown as ReportData,
  })

/** Mutations that change apps, scans or issues refresh every list that could show them. */
export function useRefreshAll() {
  const qc = useQueryClient()
  return () => {
    for (const key of ['apps', 'home', 'issues', 'issue', 'scans', 'scan', 'events', 'projects']) {
      void qc.invalidateQueries({ queryKey: [key] })
    }
  }
}

export function useAddApp() {
  const refresh = useRefreshAll()
  return useMutation({
    // A website app (url) or a repo-only app (repo and no url: the code scan only).
    mutationFn: ({
      url = null,
      repo = null,
      repoHost = null,
      name = '',
      projectId,
    }: {
      url?: string | null
      repo?: string | null
      /** Where the repo lives; GitHub when not given. */
      repoHost?: 'github' | 'gitlab' | 'bitbucket' | null
      name?: string
      projectId?: number | null
    }) =>
      call(
        api.POST('/api/apps', {
          body: { url, repo, repo_host: repoHost, name, project_id: projectId ?? null },
        }),
      ),
    onSuccess: refresh,
  })
}

export function useAppAction(action: 'approve' | 'pause' | 'resume' | 'archive' | 'unarchive') {
  const refresh = useRefreshAll()
  const path = `/api/apps/{app_id}/${action}` as const
  return useMutation({
    mutationFn: (id: number) => call(api.POST(path, { params: { path: { app_id: id } } })),
    onSuccess: refresh,
  })
}

export function useDeleteApp() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.DELETE('/api/apps/{app_id}', { params: { path: { app_id: id } } })),
    onSuccess: refresh,
  })
}

export function useUpdateApp(id: number) {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (body: {
      name?: string
      project_id?: number
      repo?: string
      repo_branch?: string
      schedule_hours?: number
      allowed_ports?: number[]
      dkim_selectors?: string[]
      key_pages?: string[]
      openapi_path?: string
      graphql_url?: string
      test_login_url?: string
      test_login_user?: string
      test_login_pass?: string
      test_login_type?: string
      consent_reject_selector?: string
      consent_accept_selector?: string
      load_max_users?: number
      load_seconds?: number
      scope_include?: string
      scope_exclude?: string
      repo_include?: string
      repo_exclude?: string
      github_issues?: boolean
      github_issues_min_severity?: 'critical' | 'medium'
      issue_tracker?: 'github' | 'linear' | 'jira' | 'plane' | 'asana'
      pr_review?: boolean
      pr_review_fail_on?: 'critical' | 'medium'
      preview_patterns?: string[]
      preview_days?: number
      custom_header_name?: string
      custom_header_value?: string
      alerts_mute?: 'off' | 'forever' | 'until'
      alerts_muted_until?: string
      alerts_mute_down?: boolean
      drift_checks?: boolean
    }) => call(api.PATCH('/api/apps/{app_id}', { params: { path: { app_id: id } }, body })),
    onSuccess: refresh,
  })
}

/** Read the app's sitemap and home-page links and return the pages found, for the page picker. */
export function useDiscover(id: number) {
  return useMutation({
    mutationFn: () =>
      call(api.POST('/api/apps/{app_id}/discover', { params: { path: { app_id: id } } })),
  })
}

/** Start a scan of the checks picked in the New scan pop-up. */
export function useStartScan() {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: ({
      appId,
      kinds,
      options,
    }: {
      appId: number
      kinds: string[]
      options?: Record<string, Record<string, unknown>>
    }) => call(api.POST('/api/scans', { body: { app_id: appId, kind: 'custom', kinds, options } })),
    onSuccess: refresh,
  })
}

export function useRecheck() {
  return useMutation({
    mutationFn: (id: number) =>
      call(api.POST('/api/issues/{finding_id}/recheck', { params: { path: { finding_id: id } } })),
  })
}

export function useSetIssueStatus(id: number) {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: (body: { status: 'open' | 'ignored' | 'fixed' | 'expected'; reason?: string }) =>
      call(
        api.PATCH('/api/issues/{finding_id}', {
          params: { path: { finding_id: id } },
          body: { reason: '', ...body },
        }),
      ),
    onSuccess: refresh,
  })
}

/** "This change is ours" on an issue of the site content watch: the page as it is now becomes
 * its baseline and the issue closes. */
export function useAcceptChange(id: number) {
  const refresh = useRefreshAll()
  return useMutation({
    mutationFn: () =>
      call(
        api.POST('/api/issues/{finding_id}/accept-change', {
          params: { path: { finding_id: id } },
        }),
      ),
    onSuccess: refresh,
  })
}

// --- uptime, speed, summary, home (free-form JSON endpoints, typed in types.ts) ------------------
export const useUptime = (appId: number, enabled = true, days: UptimeDays = 30) =>
  useQuery({
    enabled,
    queryKey: ['apps', appId, 'uptime', days],
    queryFn: async () =>
      (await call(
        api.GET('/api/apps/{app_id}/uptime', {
          params: { path: { app_id: appId }, query: { days } },
        }),
      )) as unknown as UptimeData,
    // Keep the squares on screen while another range loads, so the card doesn't jump.
    placeholderData: (prev) => prev,
  })

export const useSpeed = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'speed'],
    queryFn: async () =>
      (await call(
        api.GET('/api/apps/{app_id}/speed', {
          // The API's limit, in test runs: the page's time range cuts them to days.
          params: { path: { app_id: appId }, query: { history: 365 } },
        }),
      )) as unknown as SpeedData,
  })

/** The pages the New scan pop-up offers for the speed test: saved pages, then pages found from the
 * sitemap and home-page links (legal ones marked), at most 20. Finding pages makes a few requests
 * to the app, so it waits until the Speed check is picked (`enabled`) and is kept a few minutes. */
export const useSpeedPages = (appId: number | undefined, enabled: boolean) =>
  useQuery({
    // Not under ['apps']: refreshing the app lists must not look for pages again.
    queryKey: ['speed-pages', appId],
    queryFn: () =>
      call(api.GET('/api/apps/{app_id}/speed/pages', { params: { path: { app_id: appId ?? 0 } } })),
    enabled: enabled && appId !== undefined,
    staleTime: 5 * 60_000,
    retry: false,
  })

/** Score, open-issue and uptime history of one app plus time to fix, for the last 30, 90 or 365 days. */
export const useTrends = (appId: number, days: 30 | 90 | 365) =>
  useQuery({
    queryKey: ['apps', appId, 'trends', days],
    queryFn: async () =>
      (await call(
        api.GET('/api/apps/{app_id}/trends', {
          params: { path: { app_id: appId }, query: { days } },
        }),
      )) as unknown as TrendsData,
  })

export const useAppSummary = (appId: number) =>
  useQuery({
    queryKey: ['apps', appId, 'summary'],
    queryFn: async () =>
      (await call(
        api.GET('/api/apps/{app_id}/summary', { params: { path: { app_id: appId } } }),
      )) as unknown as AppSummary,
  })

export const useHome = () => {
  const { projectId } = useProject()
  return useQuery({
    queryKey: ['home', { projectId }],
    queryFn: async () =>
      (await call(
        api.GET('/api/home', { params: { query: { project_id: projectId ?? undefined } } }),
      )) as unknown as HomeData,
    refetchInterval: 15_000,
  })
}
