// Docs page "What SecFlash is": what it checks, where the data stays, the find, fix, verify loop
// and one issue followed from the report to the re-check.
// Uses: ../types. Used by: ./index (Start here group).
import type { DocPage } from '../types'

export const INTRODUCTION_PAGE: DocPage = {
  id: 'introduction',
  label: 'What SecFlash is',
  summary:
    'A security checker on your own server that finds problems, tells you the fix and checks it again.',
  keywords: 'about overview self-hosted intro what is find fix verify loop re-check',
  blocks: [
    {
      id: 'what-it-is',
      title: 'What it does',
      level: 2,
      paras: [
        'SecFlash is a security checker you install on your own server or computer. It checks the websites, [[repo|repos]] and servers you add, lists each problem as an issue with the steps to fix it, and runs the same check again after your fix to confirm the problem is gone.',
        'Your apps, issues and reports stay in SecFlash’s own database on that machine. There is no hosted account. Some checks ask a public service about your domain, such as Google’s PageSpeed service for speed tests. [What leaves your server](/docs/data-leaving) lists each one and what it is sent.',
      ],
    },
    {
      id: 'find-fix-verify',
      title: 'Find, fix, verify',
      level: 2,
      defs: [
        [
          'Find',
          'A check reads your app or server and changes nothing on it. Each problem becomes an issue with a code such as SF-SEC-104, a severity and the steps to fix it.',
        ],
        ['Fix', 'You make the change, or your coding agent does it over [[MCP]].'],
        [
          'Verify',
          'The check that found the problem runs again. If the problem is gone, the issue is marked fixed.',
        ],
      ],
    },
    {
      id: 'one-issue',
      title: 'One issue from start to finish',
      level: 2,
      steps: [
        "You add `https://example.com` under **Apps** and run a report. It lists “Content security policy lets untrusted scripts run” (SF-SEC-104). The site’s policy allows `'unsafe-inline'` scripts.",
        'You open the issue. It says in a few sentences what the problem is and why it matters, then how to fix it, with the evidence underneath.',
        'You change the [[header]] where your site sets it (the web server or the app’s config) and deploy.',
        'On the issue you press **Re-check**. Only the headers check runs again, and it answers “Fixed. This issue is gone.” or “Still there. The check found it again.”',
        "Later reports keep reading the header. If a deploy brings `'unsafe-inline'` back, the issue opens again, marked **Came back**, and you get an alert.",
      ],
    },
  ],
}
