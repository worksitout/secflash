// Docs page "Issues and their states": the Issues list, what each state means and how an issue gets
// there, re-check, ignore, mark as expected, snooze, assign and note, and who can do what. Facts
// follow pages/issues, components (IssueRow, IssueBulkActions, SnoozeDialog, MarkExpected),
// api/app/routes/issues.py and api/app/mcptools/issues.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const ISSUES_PAGE: DocPage = {
  id: 'issues',
  label: 'Issues and their states',
  summary: 'How an issue opens and closes, and what you can do with it in between.',
  keywords:
    'issue finding status open fixed ignored expected snoozed came back marked fixed re-check recheck ignore reason mark as expected bring back reopen snooze open now assign assigned note timeline bulk filter false alarm',
  blocks: [
    {
      id: 'list',
      title: 'The Issues list',
      level: 2,
      body: [
        {
          p: 'Every problem a check finds becomes an issue. **Issues** in the sidebar lists them across all your apps. Narrow the list with the search box, the **Severity** and **Confidence** buttons, and the lists for category, [[OWASP Top 10|OWASP]] category, status, the person it is assigned to, the app and when it was found.',
        },
        {
          p: 'Click a row to open the issue in a panel. It says in a few sentences what the problem is and why it matters, then how to fix it, with the [[evidence]] underneath. **Open issue page** in the panel shows the same on a page of its own, with the timeline and the buttons described below.',
        },
        {
          p: 'One issue is one problem in one place in one app. The same problem on the same page stays one issue however many scans see it.',
        },
        {
          shot: {
            id: 'issue-evidence',
            alt: 'An issue page: severity, status and confidence at the top, what it is and why it matters, how to fix it, the evidence with the data flow from where the input comes in to where it ends up, and the Re-check button.',
          },
        },
      ],
    },
    {
      id: 'states',
      title: 'States',
      level: 2,
      table: {
        head: ['State', 'What it means', 'How it gets there'],
        rows: [
          ['Open', 'The last run of its check found it.', 'A check finds it.'],
          [
            'Fixed',
            'A later run of the same check no longer finds it.',
            'By itself. An issue closes only when its check ran and read the page.',
          ],
          [
            'Marked fixed by you',
            'You say it is fixed, before a check has confirmed it.',
            'Tick open issues on the Issues page and press **Mark as fixed**. The next report with that check confirms it or reopens it.',
          ],
          [
            'Came back',
            'A fixed issue was found again.',
            'By itself. The issue opens again, its timeline says **Came back**, and an alert goes out.',
          ],
          [
            'Ignored',
            'You accept it, with a reason.',
            '**Ignore with reason**. It stays ignored while checks keep finding it, until you press **Reopen**.',
          ],
          [
            'Expected',
            'It is how the app is meant to be.',
            '**Mark as expected**. No reason needed. **Bring back** opens it again.',
          ],
          [
            'Snoozed',
            'Hidden until a day you pick.',
            '**Snooze**. It opens again by itself on that day, or when you press **Open now**.',
          ],
        ],
      },
    },
    {
      id: 'recheck',
      title: 'Re-check one issue',
      level: 2,
      body: [
        {
          p: 'After a fix, open the issue’s page and press **Re-check**. That issue’s check runs again by itself, and a message answers “Fixed. This issue is gone.” or “Still there. The check found it again.”',
        },
        {
          p: 'To re-check many, tick issues in the list (or all shown) and press **Re-check** in the bar above them.',
        },
        {
          p: 'Note: an uptime issue stays open while the app is down and closes by itself when the uptime checks pass again. An issue from the [site content watch](/docs/site-watch) has **This change is ours** in place of Re-check. A known-exploited holes issue is confirmed by running that check again from **New report**, where it shows its warning first.',
        },
      ],
    },
    {
      id: 'ignore',
      title: 'Ignore with reason',
      level: 2,
      paras: [
        'Use it for an open issue you accept, such as a [[header]] your site has no use for. The button is on the issue’s page, and as **Ignore** in the bar when you tick several. You say why, and the reason shows on the issue.',
      ],
    },
    {
      id: 'expected',
      title: 'Mark as expected',
      level: 2,
      paras: [
        'Hover a result, or move to it with the Tab key, and a thumbs-up button shows at the end of its row. The issue’s panel and page have it as **Mark as expected**. It works in reports, the Issues list, the app pages, Overview and on the Server and Cloud pages. The result leaves the list at once, with **Undo** on the message.',
        'An expected result stops counting in scores, open counts, alerts, Next steps and open-issue exports, and later scans keep it that way. An issue tracked in GitHub, Linear or Jira closes there as not planned, and bringing it back reopens it. See [Issues and pull requests](/docs/issue-trackers).',
        'To see expected issues, pick **Expected** under **Status** on the Issues page. Each row has **Bring back**. On the Server and Cloud pages they sit under **Marked as expected**. Each change is in **Settings**, **Logs** with who made it.',
      ],
    },
    {
      id: 'snooze',
      title: 'Snooze',
      level: 2,
      paras: [
        'Snooze hides an open issue until **Tomorrow**, **In a week**, **In a month** or a date you pick, up to a year ahead, with a reason if you like. While it sleeps it leaves the open lists, scores, counts and alerts. Its GitHub, Linear or Jira issue and its PagerDuty incident stay open.',
        'If a scan finds it at a higher [[severity]], it opens at once and alerts.',
      ],
    },
    {
      id: 'assign-note',
      title: 'Assign and note',
      level: 2,
      paras: [
        '**Assigned to**, in the issue’s panel and on its page, gives an issue to one person. Their initials show after the title, and the person gets an alert in their own Alerts list. The Issues page has an **Assigned to** filter (Anyone, Mine, Unassigned or a person) and **Assign to** in the bar for ticked issues. Removing a person from SecFlash unassigns their issues.',
        'A note is a line of plain text you add under **Timeline** on the issue’s page. It shows there with the person and the time. The person who wrote it or an admin can delete it. Notes stay inside SecFlash.',
      ],
    },
    {
      id: 'who',
      title: 'Who can do what',
      level: 2,
      paras: [
        'Members and admins can do everything on this page. See [People and roles](/docs/users-roles).',
        'A coding agent over [[MCP]] can ignore, snooze and mark as expected medium and info issues, and reopen them. Critical issues, and Server and Cloud results, are decided in the dashboard. See [Your coding agent](/docs/mcp).',
      ],
    },
  ],
}
