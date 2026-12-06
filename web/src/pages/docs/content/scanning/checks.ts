// Docs page "Running a report": the New report pop-up, what is ticked by default, the Lighthouse
// report, ZAP and what a scheduled report runs. Facts follow lib/scanChecks.ts, NewScanDialog,
// NewScanZap, NewScanOptions and core/checks.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const CHECKS_PAGE: DocPage = {
  id: 'checks',
  label: 'Running a report',
  summary: 'Start a report, pick its checks, and see what runs when you change nothing.',
  keywords:
    'new report run report scan checks website code site pages default ticked site basics lighthouse speed google key pagespeed zap passive scheduled report schedule daily weekly monthly estimate only looks sends attacks',
  blocks: [
    {
      id: 'new-report',
      title: 'Start a report',
      level: 2,
      body: [
        {
          p: 'Adding an app starts uptime monitoring. A report starts from the **New report** button on Home, Apps, Reports, and an app’s Overview, Security and Exposure pages.',
        },
        {
          steps: [
            'Tick what to inspect. **Website** is the live site. **Code** is the app’s [[repo]], and opens once a repo is linked to the app. Press **Next**.',
            'Tick the exact checks. Website checks are listed under **Site** (requests and public records from outside) and **Pages** (what loads in a browser). Click a check to see, on the right, a rough time, whether it **only looks** or **sends attacks**, and its options.',
            'Press **Run report**.',
          ],
        },
        {
          shot: {
            id: 'new-report-checks',
            alt: 'Step two of the New report pop-up: the checks listed under Site, Pages and Code with the usual ones ticked, the picked check’s rough time and what it includes on the right, and Run report at the bottom.',
          },
        },
        {
          p: 'The bottom of the pop-up counts the ticked checks, adds up their rough times and says **only looks** or **includes attacks**. With the default ticks it reads about 9 min for Website, and about 11 min with Code.',
        },
        {
          p: 'The report opens at once and fills in as its checks finish. The heavy checks run one at a time, so a large report can wait in the queue. See [How long a scan takes](/docs/scan-time).',
        },
        { p: 'Servers have their own audit, on each server’s page under **Servers**.' },
      ],
    },
    {
      id: 'defaults',
      title: 'What is ticked by default',
      level: 2,
      body: [
        {
          table: {
            head: ['Group', 'Ticked', 'Yours to tick'],
            rows: [
              [
                'Site',
                '**Site basics** (security headers, CORS, certificate and domain, email domain, DNS hygiene, web firewall, lookalike domains, attack surface) and **Lighthouse report**',
                '**ZAP**, **API testing**, **Load test**, **Known-exploited holes**',
              ],
              [
                'Pages',
                '**Page visit**, **Keys & outdated libraries**, the two **RE exposure** checks, **Admin panels**',
                '**Exposed files**',
              ],
              ['Code', '**Code scan**, when the app has a repo', ''],
            ],
          },
        },
        {
          p: 'Site basics is one tick for eight quick checks. Attack surface is the slowest of them. It asks up to 200 of your [[subdomain|subdomains]] whether someone else could claim them, for at most 10 minutes.',
        },
        { p: '[Every check, by surface](/docs/every-check) lists what each check looks for.' },
      ],
    },
    {
      id: 'lighthouse',
      title: 'Lighthouse report',
      level: 3,
      paras: [
        'Speed tests run on Google’s servers: three runs per page and device, the middle one kept, plus numbers from real visitors when Google has them. The check runs with your own Google [[API key]], added under **Integrations**, **Speed**, **Google**.',
        'Its options pick the **Device** (both by default) and the **Reports** to fetch: Performance, Accessibility and Best practices.',
        'Its **Pages** list shows the pages saved under **App settings**, **Pages to scan**, then pages found in the [[sitemap]] and the home page’s links, at most 20. Legal pages (privacy, terms, cookie policy, imprint) are listed unticked. A scheduled report, or one started by your coding agent, tests the saved pages.',
      ],
    },
    {
      id: 'zap',
      title: 'ZAP',
      level: 3,
      paras: [
        'OWASP ZAP follows the links of your site and reads every answer. Ticked as it comes, the **ZAP** row runs the **Passive scan**, which sends nothing harmful. **Max minutes** is 10 by default and can be set from 2 to 20. **Also drive a real browser** finds more on sites built in JavaScript and takes longer.',
        'Ticking **Also run active attacks** turns it into an attack-style check. See [Attack-style checks](/docs/attack-scans).',
      ],
    },
    {
      id: 'scheduled',
      title: 'What a scheduled report runs',
      level: 2,
      paras: [
        'A scheduled report runs a fixed set: security headers, CORS, certificate and domain, email domain, DNS hygiene, speed, the page visit with its key and RE exposure checks, exposed files, admin panels, the RE exposure API check, and the code scan when the app has a repo. Once both test accounts are set, it also runs the logged-in visit. It never runs an attack-style check.',
        'Set it under **App settings**, **Scanning**, **Schedule and ports**, in **Scheduled reports**: **Off**, **Daily**, **Weekly** or **Monthly**. The schedule starts after the first report you run yourself.',
      ],
    },
  ],
}
