// Docs pages "Webhook format" (every field of the JSON the Webhook alert channel sends, for one
// alert and for a bundle) and "Metrics for Prometheus" (the token, the scrape job and each metric).
// Uses: the DocPage type. Used by: ./index (Connecting and automation).
import type { DocPage } from '../types'

const TEST_TEXT = 'If you can read this, alerts reach you.'

export const WEBHOOK_FORMAT_PAGE: DocPage = {
  id: 'webhook-format',
  label: 'Webhook format',
  summary: 'The JSON message the Webhook alert channel sends, field by field.',
  keywords:
    'webhook json payload fields post n8n alert bundle repeat severity kind finding_id app_id schema',
  blocks: [
    {
      id: 'the-request',
      title: 'The request',
      level: 2,
      paras: [
        'The **Webhook** channel in **Integrations** sends each alert as one HTTP POST with a JSON body to the address you saved. A [[webhook]] address can be an n8n workflow or any service that takes a JSON POST. SecFlash waits 20 seconds for an answer, and an answer with a [[status code]] from 200 to 299 counts as delivered. A failed delivery is tried 3 times in total.',
        '**Test** on the card sends a test alert with the same fields and the kind `test`.',
      ],
    },
    {
      id: 'one-alert',
      title: 'One alert',
      level: 2,
      body: [
        {
          table: {
            head: ['Field', 'Type', 'What it is'],
            rows: [
              ['`id`', 'number', 'The alert’s id'],
              [
                '`kind`',
                'string',
                'The alert kind, such as `app_down`, `new_critical` or `ssl_expiring`. See [What you get alerted about](/docs/alerts)',
              ],
              ['`title`', 'string', 'One line'],
              ['`message`', 'string', 'The detail under the title. Can be empty'],
              [
                '`severity`',
                'string or null',
                '`critical`, `medium` or `info` when the alert is about issues. `null` for other alerts, such as a score drop, an MCP approval or a test',
              ],
              [
                '`app_id`',
                'number or null',
                'The app, or `null` when the alert is about a server or the install',
              ],
              ['`finding_id`', 'number or null', 'The issue, when the alert is about one issue'],
              ['`at`', 'string', 'When the alert was made, ISO 8601'],
              [
                '`text`',
                'string',
                'The whole message as the chat channels get it: title, message, the app’s address and a link back to SecFlash, separated by blank lines',
              ],
              [
                '`repeat`',
                'number',
                'On a repeat of an unopened critical alert: 1 for the first repeat. The title then starts with `Repeat:`',
              ],
            ],
          },
        },
        {
          p: 'The link at the end of `text` goes to the issue when `finding_id` is set, to **Settings**, **MCP**, **Approvals** for an MCP approval, and to **Alerts** otherwise.',
        },
        { p: 'A test alert, as it arrives:' },
        {
          code: JSON.stringify(
            {
              id: 412,
              kind: 'test',
              title: 'Test alert',
              message: TEST_TEXT,
              severity: null,
              app_id: null,
              finding_id: null,
              at: '2026-11-17T09:14:03.120000+00:00',
              text: `Test alert\n\n${TEST_TEXT}\n\nhttps://secflash.example.com/alerts`,
            },
            null,
            2,
          ),
        },
      ],
    },
    {
      id: 'a-bundle',
      title: 'A bundle',
      level: 2,
      body: [
        {
          p: 'Alerts a channel held back (quiet hours, the [[rate limit]], the daily cap) arrive later as one message.',
        },
        {
          table: {
            head: ['Field', 'Type', 'What it is'],
            rows: [
              ['`kind`', 'string', 'Always `bundle`'],
              ['`title`', 'string', 'For example `3 more alerts` or `5 alerts from quiet hours`'],
              ['`count`', 'number', 'How many alerts are in it'],
              [
                '`alerts`',
                'array',
                'Each alert with the fields `id`, `kind`, `title`, `message`, `severity`, `app_id`, `finding_id` and `at`',
              ],
              [
                '`text`',
                'string',
                'The title, up to 20 alert titles, a count of the rest and a link to **Alerts**',
              ],
            ],
          },
        },
      ],
    },
  ],
}

export const METRICS_PAGE: DocPage = {
  id: 'metrics',
  label: 'Metrics for Prometheus',
  summary: 'Scores, open issues and uptime as numbers Prometheus can collect.',
  keywords: 'metrics prometheus grafana scrape gauge endpoint token bearer monitoring api/metrics',
  blocks: [
    {
      id: 'turn-it-on',
      title: 'Turn it on',
      level: 2,
      body: [
        {
          p: 'SecFlash serves its numbers at `/api/metrics` in the [[Prometheus]] text format. An admin turns the endpoint on by making a [[token]].',
        },
        {
          steps: [
            'Open **Settings**, **Advanced**, **Metrics endpoint** and press **Make a token**. The token is shown once.',
            'Add the scrape job to Prometheus:',
          ],
        },
        {
          code: [
            'scrape_configs:',
            '  - job_name: secflash',
            '    scheme: https',
            '    metrics_path: /api/metrics',
            '    scrape_interval: 1m',
            '    authorization:',
            '      credentials: <token>',
            '    static_configs:',
            '      - targets: ["secflash.example.com"]',
          ].join('\n'),
        },
        {
          p: 'Prometheus sends the token as a [[Bearer token|Bearer header]]. One scrape a minute is enough.',
        },
        {
          p: '**Make a new token** replaces the old one. **Revoke** turns the endpoint off.',
        },
      ],
    },
    {
      id: 'the-metrics',
      title: 'The metrics',
      level: 2,
      body: [
        {
          table: {
            head: ['Metric', 'Labels', 'What it is'],
            rows: [
              [
                '`secflash_app_score`',
                '`app_id`, `app`, `group`',
                'An app’s score per area (`security`, `email`, `re_exposure`, `speed`) as of its last finished report',
              ],
              [
                '`secflash_open_issues`',
                '`app_id`, `app`, `severity`',
                'Open issues per app and severity (`critical`, `medium`, `info`)',
              ],
              [
                '`secflash_app_up`',
                '`app_id`, `app`',
                '1, or 0 while the app’s down issue is open. For apps that have an address',
              ],
              ['`secflash_queue_jobs`', '`status`', 'Jobs `queued` and `running`'],
              [
                '`secflash_last_report_finished_timestamp_seconds`',
                'none',
                'When the newest finished report ended, as Unix time',
              ],
            ],
          },
        },
        { p: 'For uptime over time, use `avg_over_time(secflash_app_up[30d])`.' },
        {
          p: 'The numbers cover your live, approved apps. `app` is the app’s name, and the labels hold no address, person or key.',
        },
      ],
    },
  ],
}
