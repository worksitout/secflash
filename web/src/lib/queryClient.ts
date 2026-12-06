// The app's one React Query client. In its own file so an action that outlives its row (the Undo
// on a toast, after the list has refreshed) can still refresh the lists.
// Uses: @tanstack/react-query, lib/apiStatus. Used by: App, api/expected,
// SendTestAlertButton.
import { QueryClient } from '@tanstack/react-query'
import { retryUnreachable } from '@/lib/apiStatus'

export const queryClient = new QueryClient({
  defaultOptions: {
    // A quiet retry only when the server couldn't be reached; an answer (4xx, 500) shows at once.
    queries: { retry: retryUnreachable, refetchOnWindowFocus: false, staleTime: 5_000 },
  },
})
