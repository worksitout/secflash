// Docs page "Issues and pull requests": GitHub issues for findings, the same in Linear, Jira, Plane
// and Asana,
// and reviews of each pull request, with the App settings blocks that turn them on.
// Uses: the DocPage type. Used by: ./index (Connecting and automation).
import type { DocPage } from '../types'

export const ISSUE_TRACKERS_PAGE: DocPage = {
  id: 'issue-trackers',
  label: 'Issues and pull requests',
  summary:
    'Open an issue in GitHub, Linear, Jira, Plane or Asana for each finding, and review each pull request.',
  keywords:
    'github issues linear jira plane asana work item task tracker ticket pull request review pr commit status comment webhook private repo secflash label sync',
  blocks: [
    {
      id: 'what-it-does',
      title: 'What it does',
      level: 2,
      paras: [
        'SecFlash can open an issue in GitHub, Linear, Jira, Plane or Asana for each finding, and can review each [[pull request]]. An admin turns both on per app in **App settings**.',
      ],
    },
    {
      id: 'github-issues',
      title: 'GitHub issues',
      level: 2,
      body: [
        {
          steps: [
            'At GitHub, give the token you saved on the GitHub card in **Integrations** one more permission: Repository permissions, Issues, Read and write.',
            'In **App settings**, **GitHub issues**, tick **Open GitHub issues for new findings** and pick the **Lowest severity**: **Critical only** or **Medium and up**. Press **Save**.',
          ],
        },
        {
          p: 'After each report SecFlash opens an issue for each new open finding at or above that severity. The title looks like `[SF-SEC-104] Content security policy lets untrusted scripts run on Shop`. The body says what the problem is, where it was found and how to fix it, and the issue carries the label `secflash`. For a leaked key it names the key’s type and where it is, never the value.',
        },
        { p: 'SecFlash keeps the GitHub issue up to date:' },
        {
          table: {
            head: ['In SecFlash', 'On GitHub'],
            rows: [
              ['Fixed', 'A comment, and the issue closes'],
              ['Came back', 'The issue reopens with a comment'],
              ['Ignored or marked as expected', 'The issue closes as not planned'],
            ],
          },
        },
        {
          p: 'An issue a person closed on GitHub stays closed unless the finding is fixed and later comes back. One sync opens up to 20 new issues and makes up to 50 closes and reopens. The rest follow with the next report.',
        },
        {
          p: 'The issues go to the app’s linked [[repo]], or to another repo picked under **Repo for the issues** in the same block. Pick another repo for an app whose code is a zip or sits on GitLab or Bitbucket.',
        },
        {
          p: 'Note: the repo must be private, because issues on a public repo are public. SecFlash checks this before every sync. If the repo turned public, the sync pauses and you get the alert “GitHub issues or reviews paused”.',
        },
      ],
    },
    {
      id: 'linear-jira',
      title: 'Linear, Jira, Plane and Asana',
      level: 2,
      body: [
        {
          steps: [
            'Connect the tracker in **Integrations**, under **Work tracking**.',
            'In **App settings**, **Issue tracker**, pick it under **Send issues to**, tick **Open Linear issues for new findings** (or the one for your tracker) and pick the **Lowest severity**. An app has one tracker.',
          ],
        },
        {
          p: 'The text and the limits are the same as for GitHub issues, and no repo is needed.',
        },
        {
          table: {
            head: ['In SecFlash', 'Linear', 'Jira', 'Plane', 'Asana'],
            rows: [
              [
                'Fixed',
                'The team’s done state',
                'A done status',
                'The first done state',
                'Completed',
              ],
              [
                'Ignored or expected',
                'The canceled state',
                'A status named like Won’t do, if there is one',
                'The cancelled state',
                'Completed',
              ],
              ['Came back', 'Backlog', 'A to do status', 'Backlog', 'Not completed'],
            ],
          },
        },
        {
          p: 'The Linear key needs Read and Write, limited to your team. The Jira token needs `read:jira-work` and `write:jira-work`. Pick a Jira project that your team alone can open. Plane and Asana tokens work as the account that made them, so that account must be a member of the project. An Asana token can do everything its account can.',
        },
        {
          p: 'Picking another tracker, team or project starts new issues there. The old ones stay where they are.',
        },
      ],
    },
    {
      id: 'pull-request-reviews',
      title: 'Pull request reviews',
      level: 2,
      body: [
        {
          p: 'On each pull request into the app’s [[branch]] (opened, pushed to or reopened), SecFlash reads what the change adds. It reads the code and never runs it. Reviews work with private repos on GitHub.',
        },
        { p: 'To turn it on:' },
        {
          steps: [
            'In **Integrations**, set up **Push webhook** and have it send Pull requests events.',
            'At GitHub, give the token two more permissions: Commit statuses and Pull requests, both Read and write.',
            'In **App settings**, **Pull request reviews**, tick **Review pull requests** and set **Fail the check at** to **Critical only** or **Medium and up**. Press **Save**.',
          ],
        },
        { p: 'A review looks for:' },
        {
          list: [
            'keys in the new commits',
            'risky code on lines the change added or changed, with the same rules as the code scan',
            'packages added, removed or moved to another version',
            'known holes and [[malicious package|malicious packages]] among the new or changed packages',
          ],
        },
        {
          p: 'On the pull request you get a commit status named SecFlash, one summary comment that is updated with each push, and comments on up to 10 changed lines. In SecFlash, **Monitoring**, **Repo updates** has one row per pull request.',
        },
        {
          p: 'Each commit is reviewed once, and an app gets 12 reviews an hour. The ignore file `.secflashignore` is read from the branch the pull request goes into, so a change cannot hide its own files.',
        },
      ],
    },
  ],
}
