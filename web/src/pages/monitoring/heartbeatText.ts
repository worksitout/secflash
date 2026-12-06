// The words and examples of the Heartbeats page: a state's label and dot colour, a number of
// minutes as "1 day" or "45 minutes", a timing split into a number and a unit for the form, and
// the copy-paste examples for a ping address (a crontab line, a systemd service, GitHub Actions
// steps). Plain functions, so they are tested on their own.
// Uses: api/hooks-heartbeats (types). Used by: HeartbeatsPage, HeartbeatDialog, tests.
import type { Heartbeat } from '@/api/hooks-heartbeats'

export const STATE: Record<Heartbeat['state'], { label: string; dot: string }> = {
  up: { label: 'Up', dot: 'bg-ok' },
  late: { label: 'Late', dot: 'bg-medium' },
  down: { label: 'Down', dot: 'bg-critical' },
  paused: { label: 'Paused', dot: 'bg-muted' },
  new: { label: 'No ping yet', dot: 'bg-muted' },
}

export const REASON: Record<Heartbeat['reason'], string> = {
  '': '',
  missed: 'no ping on time',
  failed: 'reported a failure',
  unfinished: 'started, did not finish',
}

export type Unit = 'minutes' | 'hours' | 'days'
export const UNIT_MINUTES: Record<Unit, number> = { minutes: 1, hours: 60, days: 1440 }

/** "1 minute", "45 minutes", "2 hours", "3 days": the biggest unit that divides it. */
export function span(minutes: number): string {
  const { amount, unit } = split(minutes)
  const one = unit.slice(0, -1)
  return amount === 1 ? `1 ${one}` : `${amount} ${unit}`
}

/** A timing as the form shows it: 1440 is 1 day, 90 is 90 minutes. */
export function split(minutes: number): { amount: number; unit: Unit } {
  if (minutes >= 1440 && minutes % 1440 === 0) return { amount: minutes / 1440, unit: 'days' }
  if (minutes >= 60 && minutes % 60 === 0) return { amount: minutes / 60, unit: 'hours' }
  return { amount: minutes, unit: 'minutes' }
}

export function schedule(h: Pick<Heartbeat, 'every_minutes' | 'grace_minutes'>): string {
  return `Every ${span(h.every_minutes)}, ${span(h.grace_minutes)} grace`
}

const CURL = 'curl -fsS -m 10 --retry 5 -o /dev/null'

export interface Example {
  id: string
  label: string
  /** One line over the code: where it goes. */
  where: string
  code: string
}

export function examples(url: string): Example[] {
  return [
    {
      id: 'cron',
      label: 'Cron',
      where: 'In your crontab (crontab -e). The ping is sent only when the job succeeds.',
      code:
        `0 3 * * * /usr/local/bin/backup.sh && ${CURL} ${url}\n\n` +
        '# Also report the start and a failure:\n' +
        `0 3 * * * ${CURL} ${url}/start; /usr/local/bin/backup.sh && ${CURL} ${url} || ${CURL} ${url}/fail`,
    },
    {
      id: 'systemd',
      label: 'systemd',
      where: 'In the service a timer starts. Type=oneshot makes ExecStartPost wait for the job.',
      code: [
        '[Service]',
        'Type=oneshot',
        `ExecStartPre=-${CURL.replace('curl', '/usr/bin/curl')} ${url}/start`,
        'ExecStart=/usr/local/bin/backup.sh',
        `ExecStartPost=${CURL.replace('curl', '/usr/bin/curl')} ${url}`,
        `ExecStopPost=/bin/sh -c 'if [ "$SERVICE_RESULT" != "success" ]; then ${CURL} ${url}/fail; fi'`,
      ].join('\n'),
    },
    {
      id: 'actions',
      label: 'GitHub Actions',
      where:
        'Save the address as a repository secret named SECFLASH_HEARTBEAT_URL, then add these steps at the end of the job.',
      code: [
        '      - name: Ping SecFlash',
        '        if: success()',
        `        run: ${CURL} "\${{ secrets.SECFLASH_HEARTBEAT_URL }}"`,
        '      - name: Tell SecFlash it failed',
        '        if: failure()',
        `        run: ${CURL} "\${{ secrets.SECFLASH_HEARTBEAT_URL }}/fail"`,
      ].join('\n'),
    },
  ]
}
