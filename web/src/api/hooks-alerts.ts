// React Query hooks for alerts (the feed in pages of 25 with filters, the unseen count, kinds, mark
// seen, test), what to alert on (the grouped topics and their numbers, reset to default), the
// message text of every alert (save one, reset one or all) and admin settings
// (integrations, each channel's rule), plus the Google, GitHub, heartbeat, Linear and Jira
// tests behind Integrations. useTestChannel sends the test to one channel and waits for
// what the worker did with it. The feed, the count and Mark all seen follow the
// project switcher. Uses: @tanstack/react-query, src/api/client.ts, lib/project.
// Used by: Alerts page, Sidebar, Settings tabs.
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { LIST_ROWS, usePageSize } from '@/lib/pageSize'
import { useProject } from '@/lib/project'
import { api, call } from './client'
import { waitForDelivery } from '@/lib/alertDelivery'
import type { AlertChannel } from '@/lib/integrationTypes'
import type {
  AlertRules,
  AlertTexts,
  AlertTopics,
  ChannelRule,
  ChannelRules,
  SettingsData,
} from './types'

export const ALERT_PAGE = LIST_ROWS.alerts

/** The Alerts page filters the API applies (lib/alertFilters builds them from the URL). */
export interface AlertQuery {
  kind?: string[]
  app_id?: number
  unseen?: boolean
}

/** The feed, newest first, a page (the viewer's Rows choice, else ALERT_PAGE) at a time: Load more asks for the next page by offset (the
 * API caps one answer at 500, so a growing limit broke after 20 pages). */
export const useAlertPages = (f: AlertQuery = {}) => {
  const { projectId } = useProject()
  const size = usePageSize(ALERT_PAGE)
  return useInfiniteQuery({
    queryKey: ['alerts', 'list', f, { projectId, size }],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      call(
        api.GET('/api/alerts', {
          params: {
            query: {
              kind: f.kind,
              app_id: f.app_id,
              unseen: f.unseen || undefined,
              project_id: projectId ?? undefined,
              limit: size,
              offset: pageParam,
            },
          },
        }),
      ),
    getNextPageParam: (last, pages) =>
      last.length < size ? undefined : pages.reduce((n, p) => n + p.length, 0),
    refetchInterval: 30_000,
    placeholderData: (prev) => prev,
  })
}

/** The badge on the Alerts sidebar item, for the picked project like the list: every 30 seconds. */
export const useUnseenCount = () => {
  const { projectId } = useProject()
  return useQuery({
    queryKey: ['alerts', 'unseen', { projectId }],
    queryFn: async () =>
      (
        (await call(
          api.GET('/api/alerts/unseen-count', {
            params: { query: { project_id: projectId ?? undefined } },
          }),
        )) as { count: number }
      ).count,
    refetchInterval: 30_000,
  })
}

export const useAlertKinds = () =>
  useQuery({
    queryKey: ['alert-kinds'],
    queryFn: async () => (await call(api.GET('/api/alerts/kinds'))) as string[],
    staleTime: Infinity,
  })

/** What to alert on: the groups of topics, which are on, and the numbers (admins). */
export const useAlertTopics = () =>
  useQuery({
    queryKey: ['alert-topics'],
    queryFn: async () => (await call(api.GET('/api/alerts/topics'))) as AlertTopics,
  })

export function useSaveAlertTopics() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (body: { on: string[]; numbers: Record<string, number> }) =>
      (await call(api.PUT('/api/alerts/topics', { body }))) as AlertTopics,
    onSuccess: (data) => {
      qc.setQueryData(['alert-topics'], data)
      // A kind switched off can't be picked in a channel's rule any more.
      void qc.invalidateQueries({ queryKey: ['alert-rules'] })
      void qc.invalidateQueries({ queryKey: ['settings'] })
    },
  })
}

/** Every topic and number back to what a new install has (channels are not touched). */
export function useResetAlertTopics() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async () => (await call(api.POST('/api/alerts/topics/reset'))) as AlertTopics,
    onSuccess: (data) => {
      qc.setQueryData(['alert-topics'], data)
      void qc.invalidateQueries({ queryKey: ['alert-rules'] })
      void qc.invalidateQueries({ queryKey: ['settings'] })
    },
  })
}

/** Alerts → Message text: every alert message, its default and current words and a preview. */
export const useAlertTexts = () =>
  useQuery({
    queryKey: ['alert-texts'],
    queryFn: async () => (await call(api.GET('/api/alerts/texts'))) as AlertTexts,
  })

/** An admin's own title and message for one alert message. */
export function useSaveAlertText() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async ({ id, title, message }: { id: string; title: string; message: string }) =>
      (await call(
        api.PUT('/api/alerts/texts/{text_id}', {
          params: { path: { text_id: id } },
          body: { title, message },
        }),
      )) as AlertTexts,
    onSuccess: (data) => qc.setQueryData(['alert-texts'], data),
  })
}

/** One alert message back to its default words. */
export function useResetAlertText() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (id: string) =>
      (await call(
        api.POST('/api/alerts/texts/{text_id}/reset', { params: { path: { text_id: id } } }),
      )) as AlertTexts,
    onSuccess: (data) => qc.setQueryData(['alert-texts'], data),
  })
}

/** Every alert message back to its default words. */
export function useResetAlertTexts() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async () => (await call(api.POST('/api/alerts/texts/reset'))) as AlertTexts,
    onSuccess: (data) => qc.setQueryData(['alert-texts'], data),
  })
}

export function useMarkSeen() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (id: number) =>
      call(api.POST('/api/alerts/{alert_id}/seen', { params: { path: { alert_id: id } } })),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['alerts'] }),
  })
}

/** Mark the picked alerts seen (the Alerts page's bulk action). */
export function useMarkManySeen() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (ids: number[]) =>
      (await call(api.POST('/api/alerts/seen', { body: { ids } }))) as { changed: number },
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['alerts'] }),
  })
}

/** Mark seen everything the list shows: its project, app and kinds. */
export function useMarkAllSeen() {
  const qc = useQueryClient()
  const { projectId } = useProject()
  return useMutation({
    mutationFn: (f: AlertQuery = {}) =>
      call(
        api.POST('/api/alerts/seen-all', {
          params: {
            query: { kind: f.kind, app_id: f.app_id, project_id: projectId ?? undefined },
          },
        }),
      ),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['alerts'] }),
  })
}

/** A test alert through every connected channel, or through one channel only. The timed test
 * alert's status (last sent, next) is read again. */
export function useSendTestAlert() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (channel?: AlertChannel) =>
      call(api.POST('/api/alerts/test', { params: { query: channel ? { channel } : {} } })),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['alerts'] })
      void qc.invalidateQueries({ queryKey: ['alert-chain'] })
    },
  })
}

/** The test alert to one channel, then what the worker recorded for it ("sent", "skipped", "off",
 * "error: ...") or null when it hasn't answered in time. The channel's health is read again. */
export function useTestChannel() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (channel: AlertChannel) => {
      const alert = await call(api.POST('/api/alerts/test', { params: { query: { channel } } }))
      const delivery = await waitForDelivery(alert.id, channel)
      return delivery?.[channel] ?? null
    },
    onSettled: () => {
      void qc.invalidateQueries({ queryKey: ['alerts'] })
      void qc.invalidateQueries({ queryKey: ['alert-rules'] })
    },
  })
}

/** Settings → Notifications: each channel's rule, whether it is connected and what it holds. */
export const useAlertRules = () =>
  useQuery({
    queryKey: ['alert-rules'],
    queryFn: async () => (await call(api.GET('/api/alerts/rules'))) as AlertRules,
  })

/** Save one channel's whole rule (the default rule puts it back to "every alert, right away"). */
export function useSaveAlertRule() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async ({ channel, rule }: { channel: AlertChannel; rule: ChannelRule }) =>
      (await call(
        api.PUT('/api/alerts/rules/{channel}', { params: { path: { channel } }, body: rule }),
      )) as ChannelRules,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['alert-rules'] }),
  })
}

export interface IntegrationTestResult {
  ok: boolean
  message: string
  checks: { name: string; ok: boolean; message: string }[]
}

/** The Test buttons of GitHub Issues, the repo hosts besides GitHub, and the Plane and Asana
 * trackers: one POST each. */
const REPO_TESTS = {
  'github-issues': () => api.POST('/api/integrations/github-issues/test'),
  plane: () => api.POST('/api/integrations/plane/test'),
  asana: () => api.POST('/api/integrations/asana/test'),
  gitlab: () => api.POST('/api/integrations/gitlab/test'),
  bitbucket: () => api.POST('/api/integrations/bitbucket/test'),
}
type RepoTest = keyof typeof REPO_TESTS

/** Test the saved Google key (both APIs) or GitHub token, or ping the saved heartbeat URL. */
export function useIntegrationTest() {
  return useMutation({
    mutationFn: async (
      kind: 'google' | 'github' | 'linear' | 'jira' | 'heartbeat' | RepoTest,
    ) =>
      (await call(
        kind in REPO_TESTS
          ? REPO_TESTS[kind as RepoTest]()
          : kind === 'google'
            ? api.POST('/api/integrations/google/test')
            : kind === 'github'
              ? api.POST('/api/integrations/github/test')
              : kind === 'linear'
                ? api.POST('/api/integrations/linear/test')
                : kind === 'jira'
                  ? api.POST('/api/integrations/jira/test')
                  : api.POST('/api/integrations/heartbeat/test'),
      )) as IntegrationTestResult,
  })
}

export const useSettings = () =>
  useQuery({
    queryKey: ['settings'],
    queryFn: async () => (await call(api.GET('/api/settings'))) as unknown as SettingsData,
  })

/** Show one saved key, with a current authenticator code (admins only; the server logs who saw
 * which key, never the value). The value is only returned, never cached. */
export function useRevealSecret() {
  return useMutation({
    mutationFn: async ({ key, code }: { key: string; code: string }) =>
      (
        await call(
          api.POST('/api/settings/secrets/{key}/reveal', {
            params: { path: { key } },
            body: { code },
          }),
        )
      ).value,
  })
}

/** Save some settings. Secret ones are sent only when the person typed a new value or cleared one. */
export function useSaveSettings() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async (body: Record<string, string>) =>
      (await call(api.PUT('/api/settings', { body }))) as unknown as SettingsData,
    onSuccess: (data, body) => {
      qc.setQueryData(['settings'], data)
      // A new GitHub token reads a different list of repos.
      if ('github_token' in body) void qc.invalidateQueries({ queryKey: ['github-repos'] })
      // A channel connected or a kind switched off changes the Notifications page's rules view; a
      // key saved or removed changes what Cloud, Monitoring and the Schedules page have to show.
      for (const key of ['alert-rules', 'cloud', 'monitoring-setup', 'schedules']) {
        void qc.invalidateQueries({ queryKey: [key] })
      }
    },
  })
}
