// Docs page "How long things are kept": the Keep raw report data setting (Settings, General,
// Data retention), what is removed after that time, what is always kept, the fixed lifetimes,
// and Trash and Archive. Lists follow api/app/services/retention.py.
// Uses: ../types. Used by: ./index (Running SecFlash group).
import type { DocPage } from '../types'

export const RETENTION_PAGE: DocPage = {
  id: 'data-retention',
  label: 'How long things are kept',
  summary: 'What SecFlash removes after a set time, what it always keeps, and Trash.',
  keywords:
    'retention cleanup delete old data days forever disk database grows storage keep raw scan report data trash restore deleted archive archived',
  blocks: [
    {
      id: 'setting',
      title: 'The setting',
      level: 2,
      paras: [
        '**Settings**, **General**, **Data retention** has one setting, **Keep raw report data**: 30 days, 90 days (the default), 180 days, 1 year or Forever. Once a day SecFlash removes raw data older than that. The card shows when the last cleanup ran and what it removed.',
        'With Forever, the database grows with every report.',
      ],
    },
    {
      id: 'raw',
      title: 'Removed after that time',
      level: 2,
      table: {
        head: ['What', 'Detail'],
        rows: [
          [
            'Check results',
            'What each check saw: headers, [[DNS record|DNS records]], raw tool output. The newest per app and check stays',
          ],
          [
            'Scan job details',
            'Each finished job’s inputs and error log. The error keeps its first line',
          ],
          [
            'Server audit data',
            'The raw data an audit collected. Each audit’s findings and the newest audit per server stay',
          ],
          ['Read alerts', 'Alerts marked seen. Unread alerts stay'],
          ['Activity log', 'Log entries older than the setting'],
          ['MCP approvals', 'Answered or expired Ask first requests'],
          ['App changes', 'What the hourly look saw change on an app'],
          ['Hosting changes', 'What a hosting check saw change'],
          ['Pull request reviews', 'What each review found. The comments on GitHub stay'],
          [
            'Detections',
            'What the host watch saw change on the server. The baseline and what you marked as expected stay',
          ],
        ],
      },
    },
    {
      id: 'kept',
      title: 'Always kept',
      level: 2,
      list: [
        'Findings and their history: when each was seen, fixed, ignored or reopened',
        'Reports with their summaries and scores',
        'Speed runs',
        'Apps, servers, projects, users and settings',
      ],
    },
    {
      id: 'fixed',
      title: 'Fixed, whatever is set',
      level: 2,
      body: [
        {
          table: {
            head: ['What', 'Kept for'],
            rows: [
              ['Expired login sessions', 'Removed the next day'],
              ['Sign-in attempts', '30 days'],
              ['Used and expired invite links', '30 days'],
              ['Unanswered MCP sign-ins', '1 day'],
              ['Sign-ins from the editor add-on and the secflash command', '1 day'],
              ['Unfinished sign-ins through your provider', '1 day'],
              ['Cached scripts and HAR files', '7 days'],
              ['Report PDF files', '1 day'],
              ['Threats that never matched anything of yours', '90 days'],
            ],
          },
        },
        {
          p: 'A [[HAR file]] is saved without cookies, auth headers and passwords. Of personal data a check finds, SecFlash stores the type and the count.',
        },
      ],
    },
    {
      id: 'trash',
      title: 'Trash and archive',
      level: 2,
      paras: [
        'A deleted app, project or report waits 30 days under **Settings**, **Trash** (admins only). Each row says who deleted it and when it goes for good. **Restore** brings it back as it was. **Delete forever** cannot be undone.',
        '**Archive** keeps an app’s issues and reports and stops everything else. Archived apps are under **Apps**, **Archived**, and an admin restores one from its menu. Both actions are in the app’s menu on the **Apps** page: the button at the end of the row, or a right-click on the row.',
      ],
    },
  ],
}
