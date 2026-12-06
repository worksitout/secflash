// Data hook for the install itself: whether it is the hosted version.
// Uses: the typed API client, TanStack Query. Used by: ServersPage.

import { useQuery } from '@tanstack/react-query'
import { api, call } from './client'

export const useInstall = () =>
  useQuery({ queryKey: ['install'], queryFn: () => call(api.GET('/api/install')) })

// True on one customer's box of the hosted version.
export const useHosted = () => useInstall().data?.hosted ?? false
