// Detections: what the host watch saw on the demo's own server (a new SSH key, a burst of failed
// logins, a cron file, a process pinning the CPU, a listening port and a systemd unit that was
// marked as expected), with the watch running. Titles and words are the ones
// worker/jobs/detect (rules.py, signals.py) writes; codes, techniques and how sure are real.
// Uses: api/hooks-detections, demo/fixtures (time, world), lib/issueCodes. Used by: demo/routes.
import type { Detection, WatchState } from '@/api/hooks-detections'
import { attackInfo, codeInfo } from '@/lib/issueCodes'
import { ago } from './time'
import { SERVER_ID, SERVER_NAME } from './world'

const KEY = 'SHA256:k3Yq0mG7x1dZ2vB8nR5tW4pL6sA9cE0fH1jU2iO3yXw'

/** How sure, for the codes that aren't High (core/codes/detections_events.py). */
const SURE: Record<string, [string, string]> = {
  'SF-DET-401': ['high', 'The count is exact. It says someone is guessing, not that they got in.'],
  'SF-DET-501': ['medium', 'A long build, a backup or a busy hour looks the same.'],
}

/** [id, hours ago, code, severity, status, title, detail, item] */
const SEEN: [number, number, string, string, string, string, string, string][] = [
  [
    6,
    3.4,
    'SF-DET-101',
    'critical',
    'new',
    'New SSH key for deploy',
    `A ssh-ed25519 key with the fingerprint ${KEY} can now log in as deploy.`,
    `deploy ${KEY}`,
  ],
  [
    5,
    9,
    'SF-DET-401',
    'info',
    'new',
    'Many failed SSH logins from 203.0.113.50',
    '64 failed logins in 10 minutes. Other addresses doing the same in the next day are not listed one by one.',
    '203.0.113.50',
  ],
  [
    4,
    20,
    'SF-DET-501',
    'medium',
    'new',
    'node is pinning the CPU in the container shop-web',
    'It has used 97% of one core or more for 15 minutes, and wasn’t seen doing that before.',
    'node in the container shop-web',
  ],
  [
    3,
    27,
    'SF-DET-201',
    'medium',
    'new',
    'New cron file: /etc/cron.d/backup-offsite',
    'It wasn’t there at the last look.',
    '/etc/cron.d/backup-offsite',
  ],
  [
    2,
    52,
    'SF-DET-301',
    'medium',
    'new',
    'New listening port 9100 on 0.0.0.0',
    'It listens on a public address or on every address.',
    '0.0.0.0:9100',
  ],
  [
    1,
    120,
    'SF-DET-202',
    'medium',
    'expected',
    'New systemd unit: /etc/systemd/system/node-exporter.service',
    'It wasn’t there at the last look.',
    '/etc/systemd/system/node-exporter.service',
  ],
]

export function detections(): { state: WatchState; items: Detection[] } {
  const items = SEEN.map(([id, hours, code, severity, status, title, detail, item]) => ({
    id,
    at: ago(hours),
    watch: code.startsWith('SF-DET-4') ? 'log' : 'host',
    server_id: SERVER_ID,
    server_name: SERVER_NAME,
    code,
    severity,
    title,
    detail,
    item,
    status,
    techniques: (codeInfo(code)?.attack ?? []).flatMap((t) => attackInfo(t) ?? []),
    confidence: SURE[code]?.[0] ?? 'high',
    confidence_note: SURE[code]?.[1] ?? '',
  }))
  return {
    state: {
      running: true,
      reason: '',
      every: 'every 5 minutes',
      baseline_at: ago(24 * 21),
      checked_at: ago(0.03),
      error: '',
      unread: [],
      new_last_7_days: items.filter((d) => d.status === 'new').length,
    },
    items,
  }
}
