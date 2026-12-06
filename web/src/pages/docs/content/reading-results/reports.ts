// Docs pages "Reports" (a report while it runs, what a finished one holds, the same results on the
// app's pages, the PDF and other exports, comparing two reports) and "Trends, timeline and
// changes" (the app Overview's two cards and Monitoring, Changes). Facts follow pages/reports,
// components/report, pages/settings/PdfBrandingCard, api/app/services (report_summary, report_pdf,
// schedules), pages/app (AppTimeline, TrendsSection, SecurityPage) and lib/monitoringPages.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const REPORTS_PAGE: DocPage = {
  id: 'reports',
  label: 'Reports',
  summary:
    'What a report shows while it runs and when it is done, and how to export or compare it.',
  keywords:
    'report reports scan run details live progress cancel retry run again summary fix first next steps scores overall what changed what ran owasp pdf customers print export json csv markdown compare',
  blocks: [
    {
      id: 'where',
      title: 'Where reports are',
      level: 2,
      paras: [
        '**Reports** in the sidebar lists every report. An app’s **Reports** page lists its own. Each report has one page. To start one, see [Running a report](/docs/checks).',
      ],
    },
    {
      id: 'running',
      title: 'While it runs',
      level: 2,
      paras: [
        'A queued or running report fills in live. A header at the top shows each check’s state, the time so far and **Cancel**, and the groups appear as their checks finish. It turns into the full report without a reload.',
        '**Run details** in the report’s header lists each check with its status, how long it took and any error. A failed check has **Run again**. A report where no check finished shows what failed, with **Retry** and **Delete**.',
      ],
    },
    {
      id: 'finished',
      title: 'What a finished report holds',
      level: 2,
      body: [
        {
          table: {
            head: ['Part', 'What it is'],
            rows: [
              [
                'Overall',
                'One score out of 100, the average of the groups that ran, with the open issues counted as Fix now, Fix soon and Good to know. Click a count to list its issues.',
              ],
              [
                'Summary',
                'A few lines: each group’s score, how many issues need fixing now and soon, what changed since the last report, where to start, and one line on any check that did not finish. SecFlash writes it from the report’s own data.',
              ],
              ['Fix first', 'Up to three open issues that cost the most points.'],
              [
                'Groups',
                'One tab with a score for each group that ran: Security, Exposure, Speed, Email and domain. Each lists its open issues by area. Click a row for the fix and the evidence. If a newer report exists, the issues are shown as they are now.',
              ],
              [
                'Next steps',
                'Up to five open issues to fix first, each with its SF code. Click one to jump to its row.',
              ],
              [
                'What changed',
                'Against the report before: New, Came back and Fixed. Each line jumps to its issue.',
              ],
              ['What ran', 'Each check with its result, its time and a note.'],
              [
                'Firewall note',
                'Shown at the top when the host’s firewall blocked the scan, with **How to let SecFlash through**. See [When a host blocks the scanner](/docs/host-firewall-blocks).',
              ],
            ],
          },
        },
        {
          shot: {
            id: 'report-summary',
            alt: 'The top of a finished report: its title and date, the overall score with the open issues by severity, the summary, the Fix first list and the four group scores.',
          },
        },
        {
          shot: {
            id: 'report-scores',
            alt: 'The four score boxes of a report: Security 62, Exposure 64, Speed 72, and Email and domain 90, each with its open issues and how many checks it is based on.',
          },
        },
        {
          p: 'Security and Exposure issues carry their [[OWASP Top 10]]:2025 category as a small mark, such as “OWASP A05”. The report’s Security group counts the open issues per category, and each count opens the Issues list filtered to it. [Issue codes](/docs/issue-codes) lists the codes in each category.',
        },
      ],
    },
    {
      id: 'app-pages',
      title: 'The same results on the app’s pages',
      level: 2,
      paras: [
        'An app’s **Security** page holds the report’s Security group in five sections, each with its open counts: Headers and TLS, Firewall and hosting, Attack tests, Privacy and scripts, and Code. **Exposure**, **Speed** and **Email and domain** hold the other three groups.',
      ],
    },
    {
      id: 'pdf',
      title: 'PDF and other files',
      level: 2,
      body: [
        { p: '**Export** on a finished report makes a PDF.' },
        {
          table: {
            head: ['Choice', 'What is in it'],
            rows: [
              ['**PDF (full)**', 'The whole report, every finding written out.'],
              [
                '**PDF (for customers)**',
                'For a client who asks whether you were tested: the scores per area, how many issues were found and every check that ran. Each finding’s title, address, version and evidence stay with you.',
              ],
            ],
          },
        },
        {
          p: 'Making the file can take a minute while a scan is running. The menu shows that the file is being made, with a line to cancel it, then offers the download. A file is kept for a day. A very large report writes out its 200 most serious findings and lists the rest by title.',
        },
        {
          p: 'An admin sets the name, the logo (a PNG of up to 200 KB) and the paper size of the PDFs under **Settings**, **Advanced**, **Report PDFs**.',
        },
        {
          shot: {
            id: 'settings-advanced',
            alt: 'Settings, Advanced: Image scans, Leaked keys, Report PDFs with the name in the PDF header, the paper size and Upload a PNG for the logo, and Metrics endpoint with Make a token.',
          },
        },
        {
          p: 'The same menu has **Print**, which opens the browser’s print window, and downloads of the report as JSON, CSV (the open issues) and Markdown. A coding agent gets the same three formats over [[MCP]].',
        },
      ],
    },
    {
      id: 'compare',
      title: 'Compare two reports',
      level: 2,
      body: [
        {
          p: '**Compare** in a finished report’s header lists the app’s other finished reports, the previous one first. Pick one to see the two side by side:',
        },
        {
          list: [
            'Scores per group, before and after. A group that ran different checks in the two reports (ZAP in one of them, for example) says so, since its two scores measure different things.',
            'Issues as New, Came back, Fixed, Still open, and Ignored, expected or snoozed since.',
            'Speed per page and device, for the pages both reports measured.',
            'Checks that ran in one report alone, listed apart with how many open issues they hold.',
          ],
        },
        {
          p: 'Each issue is placed by its state when each report finished, so a later fix leaves an old comparison as it was. **Export** saves the comparison as JSON or Markdown.',
        },
      ],
    },
  ],
}

export const TRENDS_PAGE: DocPage = {
  id: 'trends',
  label: 'Trends, timeline and changes',
  summary: 'Three places that show what moved over time on an app.',
  keywords:
    'trends timeline what happened and when deploy push score over time open issues uptime time to fix median average changes app changes hosting changes hourly dns certificate headers scripts before now',
  blocks: [
    {
      id: 'where',
      title: 'Where they are',
      level: 2,
      paras: [
        'The timeline and Trends are two cards on an app’s **Overview**. Changes is under **Monitoring**. For bars of the open issues per report, see [Visuals](/docs/visuals#issues).',
      ],
    },
    {
      id: 'timeline',
      title: 'Timeline',
      level: 2,
      paras: [
        'The card **What happened, and when** shows the score after each report over the last 7, 30 or 90 days. Pick **Deploys**, **Issues** or **Changes** to add those as lines on the day they happened. A sentence under the chart says what happened, such as “59 issues opened and 37 fixed in 30 days.”',
        'Click a deploy to see its next 24 hours: what changed, which issues opened, whether the app went down and how the score moved. Click a day of issues or changes to list them. A deploy is a report the deploy hook started, and a push is one a new commit started. Deploys show once one of the two is set up. See [Running from CI](/docs/ci).',
      ],
    },
    {
      id: 'trends',
      title: 'Trends',
      level: 2,
      body: [
        {
          p: '**Trends** is under the timeline, once the app has two reports. Pick 30, 90 or 365 days. Each report adds a point. It shows:',
        },
        {
          list: [
            'The score of each of the four groups after every report.',
            'The open issues after every report: all of them, or one [[severity]] you pick.',
            'The uptime for each day, for the last 90 days.',
          ],
        },
        {
          p: '**Time to fix** is one line under the charts, such as “Issues get fixed in about 7 days”. Press it for the median and the average number of days from first seen to fixed, overall and per severity, and the age of the oldest critical issue that is still open. An issue that came back counts from the first time it was seen.',
        },
      ],
    },
    {
      id: 'app-changes',
      title: 'App changes',
      level: 2,
      paras: [
        'Between reports, SecFlash looks at each app once an hour: its [[DNS record|DNS records]], its [[certificate]], the home page’s security headers and its list of scripts. That is five requests at most. The first look records what is there. After that, anything different shows under **Monitoring**, **Changes**, with **Show** set to **App changes**, with Before and Now. A part that could not be read is never called a change.',
        'Switch it off for one app under **App settings**, **General**, **Hourly checks**. Change the timing under **Monitoring**, **Schedules**, on the **App changes** row. See [Schedules](/docs/schedules).',
      ],
    },
    {
      id: 'hosting-changes',
      title: 'Hosting changes',
      level: 2,
      paras: [
        '**Show**: **Hosting changes** does the same for connected hosting accounts. Each check compares the [[firewall]] rules and settings it watches with the last check that went well. See [Hosting accounts and GitHub settings](/docs/cloud-accounts).',
        'The other choices of **Show** on **Changes** (**New**, **Fixed**, **Came back**) list issues as they opened, closed and reopened.',
      ],
    },
    {
      id: 'alerts',
      title: 'Alerts for changes',
      level: 2,
      paras: [
        'Two alerts cover these, both off until you tick them under **Alerts**, **What to alert on**. **App changed** fires for a notable change: a new outside script host, a new certificate issuer, moved DNS or a removed security header. **Hosting setting changed** fires for any hosting change. See [What you get alerted about](/docs/alerts).',
      ],
    },
  ],
}
