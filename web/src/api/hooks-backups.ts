// React Query hooks for Settings → General → Backups (admins): the backup files with the state
// of the last run, saving the backup password (write-only: no answer holds it), asking for a
// backup now and deleting a file. While a backup is being made the list is asked again every 2 s.
// Uses: @tanstack/react-query, src/api/client. Used by: BackupsCard.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, call } from './client'
import type { components } from './schema'

export type Backups = components['schemas']['BackupsOut']
export type BackupFile = components['schemas']['BackupFileOut']

const KEY = ['backups']
const POLL_MS = 2000

export const useBackups = () =>
  useQuery({
    queryKey: KEY,
    queryFn: () => call(api.GET('/api/settings/backups')),
    refetchInterval: (q) => (q.state.status !== 'error' && q.state.data?.running ? POLL_MS : false),
  })

export function useSaveBackupPassword() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (password: string) =>
      call(api.PUT('/api/settings/backups/password', { body: { password } })),
    onSuccess: (data) => qc.setQueryData(KEY, data),
  })
}

export function useBackUpNow() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => call(api.POST('/api/settings/backups')),
    onSuccess: (data) => qc.setQueryData(KEY, data),
  })
}

export function useDeleteBackup() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (file: BackupFile) =>
      call(
        api.DELETE('/api/settings/backups/{kind}/{name}', {
          params: { path: { kind: file.kind, name: file.name } },
        }),
      ),
    onSuccess: (data) => qc.setQueryData(KEY, data),
  })
}
