// Docs page "Threats": what threat matching compares against, how a match happens and what leaves
// the server, the four views and the marks on a row, the order, and the alerts. Facts follow
// pages/monitoring (ThreatsPage, ThreatPackageRow, ThreatTags, threatText), lib/monitoringPages,
// api/app/services (threat_packages, threats, schedules, alert_topics) and worker/jobs/threats.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const THREATS_PAGE: DocPage = {
  id: 'threats',
  label: 'Threats',
  summary: 'Newly published holes matched against what you run, every hour.',
  keywords:
    'threat threats monitoring cve advisory osv kev epss exploited malicious inventory sbom packages to update no fix yet watching fixed may affect you',
  blocks: [
    {
      id: 'what',
      title: 'What it does',
      level: 2,
      paras: [
        'A report says what was wrong when it ran. **Monitoring**, **Threats** matches newly published holes against what you run, every hour unless you change it.',
      ],
    },
    {
      id: 'inventory',
      title: 'What it compares against',
      level: 2,
      body: [
        { p: 'A list of names and versions, updated after each scan:' },
        {
          list: [
            'Packages in an app’s [[repo]], from the [[SBOM]] its code scan makes.',
            'Frontend libraries the page visit saw loading in your pages.',
            'The packages and OS release of the server SecFlash runs on, from each server audit (Debian and Ubuntu).',
          ],
        },
        {
          p: 'The same list is on each app’s and server’s Inventory, see [Inventory and maps](/docs/inventory).',
        },
      ],
    },
    {
      id: 'how',
      title: 'How a match happens',
      level: 2,
      paras: [
        'SecFlash downloads the newly changed entries from OSV, the public database of package holes, and compares their package names with your list on your server. On a name match it asks OSV about that one package and version. Your full package list never leaves your server. If OSV lists your exact version, the threat affects you.',
        'The first read goes a week back and appears without an alert. Older holes in your packages are on the Issues page, from the code scan.',
      ],
    },
    {
      id: 'views',
      title: 'The four views',
      level: 2,
      body: [
        {
          table: {
            head: ['Show', 'What is on it'],
            rows: [
              [
                '**To update**',
                'One row for each package with a hole and a fixed version to move to. The row says which version to update to, how many [[advisory|advisories]] that closes, and the command to copy.',
              ],
              [
                '**No fix yet**',
                'Packages with a hole and no fixed version published. A package stays here until there is one.',
              ],
              [
                '**Watching**',
                'Serious holes that match nothing you run: critical, in a package type you use, or new on the [[known-exploited list]]. No alert. Kept 90 days.',
              ],
              [
                '**Fixed**',
                'Packages a newer scan or audit no longer finds at that version, with how long ago they were fixed.',
              ],
            ],
          },
        },
        {
          p: 'Click a row to see where the package is installed (which app or server, which version, and whether it ships to users, is dev only or is on the server), how long you have been exposed, and its advisories, worst first.',
        },
      ],
    },
    {
      id: 'marks',
      title: 'The marks on a row',
      level: 2,
      defs: [
        [
          'Severity',
          'The advisory’s own [[CVSS]] rating, the worst one on a package row. Critical is 7.0 or higher, Medium is 4.0 to 6.9, Info is under 4.0 or not rated.',
        ],
        [
          'Exploited in the wild',
          'The hole is on CISA’s list of holes attackers are known to use.',
        ],
        [
          'EPSS',
          'The [[EPSS]] score: the estimated chance the hole gets used in the next 30 days.',
        ],
        ['No fix yet', 'No fixed version has been published.'],
        [
          'May affect you',
          'The product name matches something you run. Check the version yourself against the advisory.',
        ],
      ],
    },
    {
      id: 'rank',
      title: 'Order',
      level: 2,
      paras: [
        'Packages with a hole that is exploited in the wild come first, then the worse severity, then the package with more advisories.',
      ],
    },
    {
      id: 'alerts',
      title: 'Alerts',
      level: 2,
      paras: [
        'One alert per threat, at once, when it affects you and is exploited in the wild or critical. A threat that turns exploited later still gets its one alert.',
        'Two more alerts are off until you tick them under **Alerts**, **What to alert on**: **New hole in a library you use** and **New hole in server software**. See [What you get alerted about](/docs/alerts).',
        'Change the timing or turn threat matching off under **Monitoring**, **Schedules**, on the **Threat matching** row.',
        'Note: when a list cannot be read, the page says so, what is there stays, and the next check picks up where it stopped.',
      ],
    },
  ],
}
