// Docs page "Limits and numbers": every fixed number in SecFlash in one place (signing in, MCP per
// token, scans, code and uploads, alerts, the rest), each read from the module that holds it.
// Uses: the DocPage type. Used by: ./index (Reference).
import type { DocPage } from '../types'

const HEAD = ['What', 'Number']

export const LIMITS_PAGE: DocPage = {
  id: 'limits',
  label: 'Limits and numbers',
  summary: 'Every fixed number in SecFlash: time limits, sizes, counts and defaults.',
  keywords:
    'limits numbers maximum minimum default timeout size per hour rate cap password session invite upload zip repo mcp scans alerts test alert trash backups',
  blocks: [
    {
      id: 'signing-in',
      title: 'Signing in',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          ['Password length', '12 to 256 characters'],
          ['Wrong passwords or codes before a wait', '5 in 15 minutes, then 15 minutes'],
          ['Time to type the [[two-factor]] code after the password', '10 minutes'],
          ['[[Session]] length', '14 days'],
          ['[[Recovery code|Recovery codes]]', '10, each works once'],
          ['Invite link', '7 days, works once'],
          ['Email change link', '1 hour, 3 links an hour'],
          ['A saved key shown again', '30 seconds'],
          ['Your name', '60 characters'],
        ],
      },
    },
    {
      id: 'mcp',
      title: 'MCP, per token',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          ['Reports and re-checks (`run_scan`)', '5 an hour, each re-check counts'],
          ['Server audits (`run_server_audit`)', '5 an hour'],
          ['Test alerts (`send_test_alert`)', '5 an hour'],
          ['Apps added (`add_app`)', '10 an hour'],
          ['Danger zone: manage actions', '20 an hour'],
          ['Danger zone: attack-style checks', '2 an hour, also counted in the 5 scans'],
          ['Danger zone: keys saved', '10 an hour'],
          ['Ask first requests waiting at once', '20'],
          ['An unanswered Ask first request', 'Expires after 24 hours'],
          ['Expiry of a token with a danger-zone switch', '90 days at most, 30 suggested'],
        ],
      },
    },
    {
      id: 'scans',
      title: 'Scans',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          ['Heavy tools at once (the browser or ZAP)', '1'],
          ['An interrupted check starts again after', '30 minutes'],
          ['Nuclei time limit', '15 minutes'],
          ['Code scan time limit', '10 minutes'],
          ['API testing time limit', '3 minutes, 15 examples per operation'],
          ['ZAP scan length', '2 to 20 minutes, 10 by default'],
          ['Load test visitors', '100 by default, 1 to 200 in **App settings**'],
          ['Load test length', '60 seconds by default, 10 to 120'],
          ['Load test stops early after', '10 blocked answers in a row'],
          ['Pages in a speed test', '20'],
          ['PageSpeed runs per page', '3, the median counts'],
          ['Hours between scheduled reports', '0 (off) to 720'],
          ['Uptime check interval', '1, 2, 5, 10, 15 or 30 minutes'],
          ['Preview patterns per app', '20'],
          ['A preview lives', '7 days by default, 1 to 30'],
        ],
      },
    },
    {
      id: 'code-and-uploads',
      title: 'Code and uploads',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          ['[[Repo]] size for a code scan', '500 MB'],
          ['One uploaded file (a repo zip, a mobile build)', '200 MB, set by `UPLOAD_MAX_MB`'],
          ['An upload, unpacked', '500 MB in total, 100 MB per file, 50,000 entries'],
          ['Uploaded files waiting for their scan, over the whole install', '5'],
          ['`.secflashignore`', '200 lines, 64 KB'],
          ['Custom request header', 'Name 128 characters, value 4,096'],
          ['New tracker issues per sync', '20'],
          ['Tracker closes and reopens per sync', '50'],
          ['Pull request reviews per app', '12 an hour'],
          ['Comments on changed lines per review', '10'],
        ],
      },
    },
    {
      id: 'alerts',
      title: 'Alerts',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          ['Alerts of one kind per channel per day', '10, the rest as one summary'],
          ['Longest [[rate limit]]', '1,440 minutes'],
          ['Delivery tries', '3'],
          [
            'Repeat of an unopened critical alert',
            'After 4 hours by default, 3 times at most, the wait doubles each time',
          ],
          [
            'Reminder of an open critical issue',
            'Off by default; every 3, 5, 7 or 14 days when on, 4 in a row at most',
          ],
          ['Test alert on a timer', 'Off by default; every 7, 14, 30 or 90 days when on'],
          ['[[Certificate]] expiry alert', '14 days before by default, 1 to 60'],
          ['Domain expiry alert', '30 days before by default, 1 to 90'],
          ['Backup too old alert', '36 hours by default'],
          ['Disk full', 'Medium at 90%, critical at 95%'],
          ['Memory and CPU', 'Medium at 90%'],
        ],
      },
    },
    {
      id: 'other',
      title: 'Other',
      level: 2,
      body: [
        {
          table: {
            head: HEAD,
            rows: [
              ['Trash', '30 days'],
              ['Backup password', '8 characters or more'],
              ['Backup files kept on the server', 'The newest 7 nightly and 5 manual'],
              ['Backups to outside storage with [[Restic]]', '14 daily'],
              ['Report PDF logo', 'PNG, 200 KB'],
              ['Report PDF header name', '60 characters'],
              ['Discord message', '2,000 characters'],
            ],
          },
        },
        {
          p: 'How long each kind of data is kept is on [How long things are kept](/docs/data-retention).',
        },
      ],
    },
  ],
}
