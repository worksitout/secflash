// Docs page "How long a scan takes": the New report pop-up's estimate per check, the longest each
// check can run, what makes a report wait and memory. Numbers follow lib/scanChecks.ts,
// core/checks.py (heavy, last, AFTER_VISIT), the caps in worker/jobs and core/zap_options, and
// the mem_limit lines of docker-compose.yml.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const SCAN_TIME_PAGE: DocPage = {
  id: 'scan-time',
  label: 'How long a scan takes',
  summary: 'The time the pop-up estimates for each check, and what makes a report wait.',
  keywords:
    'time duration how long minutes estimate queue queued waiting heavy one at a time memory ram 4 gb cap timeout longest slow',
  blocks: [
    {
      id: 'estimate',
      title: 'The estimate in the pop-up',
      level: 2,
      paras: [
        'The **New report** pop-up adds up the estimates of the ticked checks and shows the total at the bottom. With the default ticks it says about 9 min for Website, and about 11 min with Code. The total counts the checks one after another, which is the longest case.',
      ],
    },
    {
      id: 'per-check',
      title: 'Time per check',
      level: 2,
      table: {
        head: ['Check', 'Pop-up estimate', 'Longest it can run'],
        rows: [
          ['Security headers', '10 s', ''],
          ['Certificate & domain', '10 s', ''],
          ['Email domain', '10 s', ''],
          ['CORS', '15 s', ''],
          ['DNS hygiene', '10 s', ''],
          ['Web firewall', '15 s', ''],
          ['Lookalike domains', '30 s', '150 s'],
          [
            'Attack surface',
            '3 min',
            '3 min for each of its lookups, then up to 10 min for the takeover lookups (200 hosts at most)',
          ],
          ['Lighthouse report', '90 s', '20 pages at most'],
          ['ZAP, passive scan', '5 min', '10 min by default, settable from 2 to 20'],
          ['ZAP, active attacks', '20 min', '20 min'],
          ['API testing', '3 min', '3 min'],
          ['Load test', '3 min', 'The length you set, 15 min at most'],
          ['Known-exploited holes', '10 min', '15 min'],
          ['Page visit', '60 s', ''],
          ['Keys & outdated libraries', '20 s', ''],
          ['What the JavaScript gives away', '20 s', ''],
          ['API docs, debug pages and limits', '40 s', ''],
          ['Exposed files', '2 min', '15 min'],
          ['Admin panels', '15 s', ''],
          [
            'Code scan',
            '2 min',
            'Grows with the repo: at 6,000 JavaScript files the pattern checks take about 3 min',
          ],
        ],
      },
    },
    {
      id: 'waiting',
      title: 'What makes a report wait',
      level: 2,
      paras: [
        'One heavy check runs at a time on the whole install: the page visit, the code scan, ZAP, attack surface, API testing, the load test, known-exploited holes, the logged-in visit and a mobile build. A report whose turn has not come shows as queued. The load test waits for every other check of its report.',
        'Checks that read the page visit’s results (keys and libraries, the two RE exposure checks, CORS) start when the visit finishes.',
      ],
    },
    {
      id: 'memory',
      title: 'Memory',
      level: 2,
      paras: [
        'The parts of SecFlash that always run are capped at about 3.5 GB of memory together. A ZAP scan adds about 1 GB while it runs.',
      ],
    },
  ],
}
