// React Query hooks for the /device page: the sign-in a code belongs to (which tool, the computer's
// name, when and from where it started, what the token may do), then allow or deny it.
// Uses: @tanstack/react-query, src/api/client.ts. Used by: DevicePage.
import { useMutation, useQuery } from '@tanstack/react-query'
import { api, call } from './client'

export const useDeviceRequest = (code: string) =>
  useQuery({
    queryKey: ['device-login', code],
    queryFn: () =>
      call(api.GET('/api/device/{user_code}', { params: { path: { user_code: code } } })),
    enabled: !!code,
    retry: false,
  })

export function useAnswerDevice(code: string) {
  return useMutation({
    mutationFn: (allow: boolean) =>
      call(
        allow
          ? api.POST('/api/device/{user_code}/approve', { params: { path: { user_code: code } } })
          : api.POST('/api/device/{user_code}/deny', { params: { path: { user_code: code } } }),
      ),
  })
}
