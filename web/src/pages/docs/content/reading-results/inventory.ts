// Docs page "Inventory and maps": an app's five lists, how the newest package version is read, the
// attack surface map, new names under your domain, the visitor data map with its two proofs and the consent visits, and a
// server's lists. Facts follow pages/app (InventoryPage, InventoryDependencies, InventoryLists,
// SurfaceMap, surfaceMapData, DataMapView, ConsentButtonsBlock), pages/servers/ServerInventory and
// api/app/services/schedules.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const INVENTORY_PAGE: DocPage = {
  id: 'inventory',
  label: 'Inventory and maps',
  summary: 'What an app or a server is made of, as lists and two maps, from what reports found.',
  keywords:
    'inventory dependencies packages licence license outdated latest tech stack domains endpoints third parties containers ports accounts sbom attack surface map subdomains new subdomain first seen firewall proxy unused data map consent banner trackers pixel visitor proven seen',
  blocks: [
    {
      id: 'what',
      title: 'What it is',
      level: 2,
      paras: [
        'The Inventory lists what an app or a server is made of. Every app has one in its sidebar, and every server has one on its page. The lists show what the newest reports stored, and an empty list names the report that fills it.',
      ],
    },
    {
      id: 'dependencies',
      title: 'Dependencies',
      level: 2,
      body: [
        {
          p: 'Every package from the code scan’s [[SBOM]], plus the libraries the page visit saw loading. A package found in both is one row. Link a [[repo]] to see more than what your pages load. The buttons above the list keep the **Outdated** or the **Dev only** packages.',
        },
        {
          table: {
            head: ['Column', 'What it shows'],
            rows: [
              [
                'Latest',
                'The newest public version, for npm and PyPI packages. **Up to date** means your version is the newest or newer.',
              ],
              [
                'Used in',
                'Shipped or dev. Direct or indirect shows when the [[lockfile]] records it.',
              ],
              ['Licence', 'From the SBOM.'],
              [
                'Health',
                'The project’s OpenSSF Scorecard score, once an admin turns it on. See [Routes, AI and package health](/docs/inventory-code#health).',
              ],
              [
                'Threat',
                'The worst open threat with its code, severity and fixed version. The same matches as **Monitoring**, **Threats**, see [Threats](/docs/threats).',
              ],
            ],
          },
        },
        {
          p: 'Once a day SecFlash asks npm and PyPI for the newest version of each package, by name alone. Set the timing or turn it off under **Monitoring**, **Schedules**, **Newest package versions**.',
        },
      ],
    },
    {
      id: 'lists',
      title: 'The other lists',
      level: 2,
      body: [
        {
          table: {
            head: ['List', 'What it shows', 'Where it comes from'],
            rows: [
              [
                'Tech stack',
                'Framework, language, database, payments, hosting, CDN, web server, firewall, certificate issuer, mail records',
                'Your packages, response headers, the firewall check, DNS',
              ],
              [
                'Domains',
                'The app’s address, plus the names certificate logs hold for your domain',
                'The attack surface check',
              ],
              [
                'API endpoints',
                'Calls the logged-out page visit made, and routes your JavaScript names. Access is stated for the calls the visit made.',
                'The page visit',
              ],
              [
                'Third parties',
                'Outside companies your pages talk to: on which pages, in which country, whether they set cookies, and the kinds of data each gets',
                'The page visit',
              ],
            ],
          },
        },
        {
          p: 'The page visit leaves the consent banner alone, so a cookie in Third parties was set before consent.',
        },
        {
          p: 'Two more lists show once a code scan finds something for them: **AI** and **Routes**. See [Routes, AI and package health](/docs/inventory-code).',
        },
      ],
    },
    {
      id: 'surface-map',
      title: 'The attack surface map',
      level: 2,
      body: [
        {
          p: '**Domains** opens on a map of your [[attack surface]] in five columns, left to right: **Domain**, **Names**, **Firewall or proxy**, **Server or host** and **What answers** (open ports). Names with no answer fold into one box labelled **Unused**. **Table** shows the plain list.',
        },
        {
          table: {
            head: ['Mark', 'Meaning'],
            rows: [
              ['Red dot', 'A critical issue on that box'],
              ['Orange dot', 'A medium issue'],
              ['Blue dot', 'An info issue'],
              ['Green dot', 'Nothing found'],
              ['Grey dot', 'Not checked'],
              ['Dashed orange line', 'A name that points at something that no longer exists'],
            ],
          },
        },
        {
          p: 'Hover a box to trace its path. Click one with a problem to open the issue, and click a server to list its containers. **Only problems** dims everything off the path of a critical or medium issue.',
        },
        {
          p: 'The map is drawn from the attack surface check, joined with your Cloudflare, Hetzner and DigitalOcean checks when those are connected. The line under it says when each part was read.',
        },
        {
          shot: {
            id: 'surface-map',
            alt: 'The attack surface map in five columns: the domain, its names, the firewall or proxy, the server or host and what answers there. A dashed orange line runs from the name assets to a host that doesn’t exist.',
          },
        },
      ],
    },
    {
      id: 'new-names',
      title: 'New names',
      level: 2,
      body: [
        {
          p: 'The first attack surface check lists the names under your domain quietly. A name that shows up later is marked **New** in **Table** for 30 days, with the day SecFlash first saw it. **New** above the table shows only those.',
        },
        {
          p: 'A daily look at crt.sh, a public log of [[certificate|certificates]], finds new names between reports. See the **New subdomain** alert in [What you get alerted about](/docs/alerts).',
        },
      ],
    },
    {
      id: 'data-map',
      title: 'The visitor data map',
      level: 2,
      body: [
        {
          p: '**Third parties** opens on a map with three columns: **Comes from** (where a kind of data starts), **Sent by** (the script that sends it) and **Goes to** (the company that gets it). Click a box to list every kind of data that passes through it. **Needs a look** dims every flow but the ones marked in orange. SecFlash stores the kind (email address, visitor ID, page address), never a value and never a request.',
        },
        { p: 'Each kind of data on the map has one of two proofs:' },
        {
          defs: [
            [
              'Proven',
              'The test account’s login name from **App settings**, **Test login** was found in a request to another company, as typed, encoded or hashed the way ad pixels do it. Drawn as a thick line.',
            ],
            [
              'Seen',
              'The browser reported the request and the script that made it. For known tools SecFlash reads the tool’s own format (the `cid` field of a Google Analytics request is a visitor ID). For the rest it looks for the page address, one of your cookie values, text shaped like an email, or an ID inside the page address.',
            ],
          ],
        },
      ],
    },
    {
      id: 'consent',
      title: 'Consent',
      level: 2,
      body: [
        {
          p: 'The map compares three visits: one that touches nothing, one that clicks the banner’s reject button, and one in a fresh browser that clicks accept. SecFlash finds the buttons of known consent tools, and of others by common button words in ten languages. An admin can name the buttons under **App settings**, **Scanning**, **Consent banner buttons**. On a site with no banner the map says “No consent banner found” and shows the untouched visit.',
        },
        { p: 'Four kinds of flow open an issue:' },
        {
          table: {
            head: ['Code', 'Flow'],
            rows: [
              ['SF-SEC-505', 'Personal data reaches an advertising company'],
              ['SF-SEC-506', 'Data is still sent after the visitor said no'],
              ['SF-SEC-507', 'Data is sent before any choice'],
              ['SF-SEC-508', 'A page address holds a user ID or an email'],
            ],
          },
        },
        {
          p: 'The map covers what a visitor’s browser sends. The visit reads pages and submits no form.',
        },
      ],
    },
    {
      id: 'servers',
      title: 'On a server',
      level: 2,
      paras: [
        'A server’s Inventory has **Packages**, **Ports**, **Containers** and **Accounts**, from the newest audit. A server with outside checks alone shows its open ports. See [Outside and inside checks](/docs/server-checks).',
      ],
    },
  ],
}
