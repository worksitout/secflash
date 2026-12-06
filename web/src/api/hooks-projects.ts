// React Query hooks for projects (list with app counts and the caller's pin, create, change, pin)
// and the GitHub repos the saved token can read.
// Deleting a project is a move to Trash (api/hooks-trash).
// Uses: @tanstack/react-query, src/api/client.ts. Used by: ProjectSwitcher, NewProjectDialog,
// ProjectSettingsPage, ProjectHeader, HomePage, OpenOnPinned, AddAppForm,
// AppSettingsPage, Sidebar, RepoLink, integrations/GithubAppRepos.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type Project = components['schemas']['ProjectOut']

export const useProjects = () =>
  useQuery({ queryKey: ['projects'], queryFn: () => call(api.GET('/api/projects')) })

function useRefreshProjects() {
  const qc = useQueryClient()
  return () => {
    for (const key of ['projects', 'apps', 'home']) void qc.invalidateQueries({ queryKey: [key] })
  }
}

export function useCreateProject() {
  const qc = useQueryClient()
  const refresh = useRefreshProjects()
  return useMutation({
    mutationFn: (body: components['schemas']['ProjectCreate']) =>
      call(api.POST('/api/projects', { body })),
    // The new project joins the cached list at once, so it can be picked before the list is
    // read again (the switcher drops a picked project the list doesn't have).
    onSuccess: (project) => {
      qc.setQueryData<Project[]>(['projects'], (old) => (old ? [...old, project] : old))
      refresh()
    },
  })
}

/** Change a project's name, description or colour; a field left out stays as it is. */
export function useUpdateProject() {
  const refresh = useRefreshProjects()
  return useMutation({
    mutationFn: ({ id, ...body }: { id: number } & components['schemas']['ProjectUpdate']) =>
      call(api.PATCH('/api/projects/{project_id}', { params: { path: { project_id: id } }, body })),
    onSuccess: refresh,
  })
}

/** Pin a project for the signed-in person (their dashboard opens on it), or take the pin off.
 * The server answers with the new list, which replaces the cached one. */
export function usePinProject() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: ({ id, pinned }: { id: number; pinned: boolean }) => {
      const params = { path: { project_id: id } }
      return call(
        pinned
          ? api.PUT('/api/projects/{project_id}/pin', { params })
          : api.DELETE('/api/projects/{project_id}/pin', { params }),
      )
    },
    onSuccess: (data) => qc.setQueryData(['projects'], data),
  })
}

/** Repos the saved GitHub token can read (for the repo picker). Fails with a plain sentence when
 * GitHub isn't connected yet. */
/** One repo the token can read; `homepage` is its website field on GitHub ("" when unset). */
export type GithubRepo = {
  full_name: string
  default_branch: string
  private: boolean
  homepage?: string
  /** Nothing pushed yet (GitHub size 0): marked "(empty)" and never suggested. */
  empty?: boolean
}

export const useGithubRepos = (enabled = true) =>
  useQuery({
    enabled,
    queryKey: ['github-repos'],
    queryFn: async () => (await call(api.GET('/api/github/repos'))) as GithubRepo[],
    staleTime: 60_000,
  })
