// One integration's status for its badge: connected or not connected.
// Uses: lib/integrationTypes (isConnected). Used by: Directory, IntegrationDetail.
import type { SettingsData } from '@/api/types'
import { type Integration, isConnected } from '@/lib/integrationTypes'
import type { Status } from './IntegrationCard'

export function statusOf(it: Integration, s: SettingsData): Status {
  return isConnected(it, s) ? 'connected' : 'none'
}
