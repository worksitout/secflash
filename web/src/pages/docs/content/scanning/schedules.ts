// Docs page "Schedules": Monitoring, Schedules: each timer with its default and range, what Off
// means, uptime timing and what is set elsewhere. Facts follow api/app/services/schedules.py
// (TIMERS), core/uptime.py, pages/monitoring/SchedulesPage.tsx and lib/monitoringPages.ts.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const SCHEDULES_PAGE: DocPage = {
  id: 'schedules',
  label: 'Schedules',
  summary: 'When each thing is checked, and how to change it.',
  keywords:
    'schedules schedule timer timers timing interval how often minutes hourly daily off machine health threat matching commit check hosting uptime host watch site content watch nuclei templates manual only quiet hours',
  blocks: [
    {
      id: 'the-page',
      title: 'The Schedules page',
      level: 2,
      paras: [
        '**Monitoring**, **Schedules** lists everything SecFlash does on a timer, how often it runs and when it runs next, in three parts listed under it in the Monitoring sidebar: **Checks**, **Uptime** and **Reports and audits**. Everyone can read it, and so can a coding agent. An admin changes a timing in the dashboard, and each change is in the logs with who made it.',
      ],
      shots: [
        {
          id: 'schedules-page',
          alt: 'Monitoring, Schedules, Checks: each timer with how often it runs, when it runs next and a menu to change it, under On this install and Hosting accounts.',
        },
      ],
    },
    {
      id: 'what-can-be-set',
      title: 'What can be set',
      level: 2,
      body: [
        {
          table: {
            head: ['Timer', 'Default', 'Range', 'Off allowed'],
            rows: [
              ['Machine health', 'Every minute', 'Every minute to every hour', 'No'],
              [
                'Host watch (this server only)',
                'Every minute',
                'Every minute to every hour',
                'Yes',
              ],
              [
                'Updates and backup watch (this server only)',
                'Every 6 hours',
                'Every hour to once a day',
                'Yes',
              ],
              ['Threat matching', 'Every hour', 'Every 15 minutes to once a day', 'Yes'],
              ['App changes', 'Every hour', 'Every hour to once a day', 'Yes'],
              ['Site content watch', 'Every 30 minutes', 'Every 15 minutes to once a day', 'Yes'],
              [
                'Code scan commit check',
                'Every 10 minutes',
                'Every 5 minutes to once a day',
                'Yes',
              ],
              ['Newest package versions', 'Once a day', 'Once a day to every 7 days', 'Yes'],
              ['New Nuclei templates', 'Every 7 days', 'Every 7 days', 'Yes'],
              ['GitHub repo settings', 'Once a day', 'Every hour to every 7 days', 'Yes'],
              ['Hosting accounts, per provider', 'Once a day', 'Every hour to every 7 days', 'Yes'],
              [
                'Uptime, per app and per server',
                'Every minute',
                'Every 30 seconds to every 30 minutes',
                'No',
              ],
            ],
          },
        },
        {
          p: 'A change takes effect within about a minute. A GitHub push [[webhook]] starts a code scan at once, whatever the commit check says. One app can be left out of App changes under **App settings**, **General**, **Hourly checks**.',
        },
      ],
    },
    {
      id: 'off',
      title: 'What Off means',
      level: 2,
      paras: [
        'The timer stops and its row says so. Issues stay as they were. A hosting account can still be checked by hand with **Run check** on the Cloud page, and a report still finds known holes with threat matching off.',
        'Machine health is always on because it is what warns you when the server runs out of disk or memory. Uptime is always on because it also watches certificates and domain expiry. To stop watching an app, pause it under **App settings**, **General**, **Monitoring**.',
      ],
    },
    {
      id: 'uptime',
      title: 'Uptime timing and alerts',
      level: 2,
      paras: [
        'Something counts as down after 3 failed checks in a row. At every minute, the alert comes within about 3 minutes, and a restart or deploy that takes longer shows as a short outage. At every 30 seconds, that is about a minute and a half. At every 30 minutes, an outage alert arrives about an hour and a half after the site went down.',
        'Certificate and domain expiry are checked about once an hour, whatever the uptime timing is.',
      ],
    },
    {
      id: 'elsewhere',
      title: 'Set elsewhere',
      level: 2,
      body: [
        {
          p: '**Reports and audits** lists these with their timing, and the **Change** link on a row opens the place where it is set.',
        },
        {
          table: {
            head: ['What', 'Where'],
            rows: [
              ['Reports per app', '**App settings**, **Scanning**, **Schedule and ports**'],
              ['Audits per server', 'The **Schedule** card on the server’s page'],
              [
                'Test alert, repeat of an unopened critical alert, reminder for an open issue',
                'The **Change** link on its row under **Alert follow-ups**',
              ],
            ],
          },
        },
        {
          p: 'Note: the attack-style checks (ZAP with active attacks, the load test, API testing and known-exploited holes) show as **Manual only**. A person starts each one.',
        },
        {
          p: 'Note: quiet hours are a different setting. They hold back alerts per channel while the checks keep running.',
        },
      ],
    },
  ],
}
