// Docs page "Where things are": the main sidebar, an app's sidebar, Monitoring's sidebar, Settings
// and Integrations, entry by entry (names from components/Sidebar, ProjectSwitcher, UserMenu,
// lib/monitoringPages and lib/integrations).
// Uses: ../types. Used by: ./index (Start here group).
import type { DocPage } from '../types'

export const WHERE_THINGS_ARE_PAGE: DocPage = {
  id: 'where-things-are',
  label: 'Where things are',
  summary: 'Each sidebar entry and what is behind it.',
  keywords:
    'sidebar menu navigation home apps servers cloud protections monitoring issues reports alerts mcp settings integrations projects project settings search',
  blocks: [
    {
      id: 'main-sidebar',
      title: 'The main sidebar',
      level: 2,
      table: {
        head: ['Entry', 'What is behind it'],
        rows: [
          [
            '**Project** picker (top)',
            'Projects group apps, for example a website and its API. Picking one filters Home, Apps, Issues, Reports and Alerts to that project. **All projects** shows everything.',
          ],
          [
            '**Search**',
            'Opens with Ctrl+K. Jumps to an app, an issue, a report, a Settings section or a docs page, and starts **New report** or **Add app**.',
          ],
          ['**Home**', 'Your apps with their scores, the top fixes and what happened lately.'],
          [
            '**Apps**',
            'Every website, API and [[repo]] you added. Opening an app swaps the sidebar for that app’s pages.',
          ],
          [
            '**Servers**',
            'The server SecFlash runs on (**This server**) and any other server you add, each with its audit.',
          ],
          ['**Cloud**', 'Your hosting accounts and GitHub repo settings, and what your repos use.'],
          [
            '**Protections**',
            'Outside tools such as a [[firewall]] or a tunnel, as cards with their state.',
          ],
          ['**Monitoring**', 'What changed between reports. It has its own sidebar, below.'],
          ['**Issues**', 'Every problem found, across all apps.'],
          ['**Reports**', 'Every report, with live progress while one runs.'],
          ['**Alerts**', 'Every alert that fired, with a count of unseen ones.'],
          [
            'Your name (bottom)',
            'Theme, **Integrations**, **Settings**, then **Docs** and **Log out**.',
          ],
        ],
      },
      paras: [
        'From top to bottom. Apps, Servers and Cloud sit under the caption **Systems**; Monitoring, Issues, Reports and Alerts under **Security**; Protections, Agent prompts and Docs under **Resources**.',
        'These pages open from **Docs** in the menu under your name, and from the **?** at the right end of the top bar, which opens the page that matches the screen you are on.',
      ],
    },
    {
      id: 'projects',
      title: 'Projects',
      level: 2,
      paras: [
        'Under the list of projects in the picker, **New project** adds one and **Project settings** opens the page where you change a project’s name, description and colour, pin it so the dashboard opens on it, or delete it.',
      ],
      shots: [
        {
          id: 'project-settings',
          alt: 'Project settings for the Storefront project: the project picker, then Name, Description, six colour squares and Save, a Pin button beside Open the dashboard here, and Delete.',
        },
      ],
    },
    {
      id: 'app-sidebar',
      title: 'An app’s sidebar',
      level: 2,
      table: {
        head: ['Entry', 'What is behind it'],
        rows: [
          ['**Overview**', 'Scores, recent reports, the Timeline and Trends.'],
          ['**Issues**', 'The Issues list, kept to this app.'],
          ['**Reports**', 'This app’s reports.'],
          [
            '**Visuals**',
            'Drawings of the app: where visitor data travels in the code, where the issues sit and how the open issues changed.',
          ],
          [
            '**Security**, **Exposure**, **Speed**, **Email and domain**',
            'The four groups of a report, each with its open issues.',
          ],
          ['**Uptime and SSL**', 'Uptime history, the [[certificate]] and the domain’s expiry.'],
          ['**Inventory**', 'Dependencies, Tech stack, Domains, API endpoints and Third parties.'],
          [
            '**App settings**',
            'General, Scanning, Previews, Test login, Email and domain, Danger zone.',
          ],
        ],
      },
    },
    {
      id: 'monitoring-sidebar',
      title: 'Monitoring’s sidebar',
      level: 2,
      table: {
        head: ['Entry', 'What is behind it'],
        rows: [
          ['**Overview**', 'Status of everything watched, and **Setup steps**, under Overview in the sidebar.'],
          ['**Detections**', 'Events and changes on the server SecFlash runs on.'],
          [
            '**Changes**',
            'Changes to your apps’ [[DNS]], certificates, headers and scripts, and to hosting settings.',
          ],
          ['**Threats**', 'Known holes in something you run.'],
          ['**Repo updates**', 'Pull requests SecFlash flagged, and package changes.'],
          ['**Coverage**', 'Which attack techniques your checks cover.'],
          ['**Schedules**', 'Everything on a timer, how often it runs and when it runs next.'],
        ],
      },
    },
    {
      id: 'settings-integrations',
      title: 'Settings and Integrations',
      level: 2,
      paras: [
        '**Settings** has the sections Account, General, MCP, Users, Trash (admins only), Notifications, Appearance, Advanced and Logs. **MCP** is where you connect a coding agent such as Claude, manage its tokens and answer the calls waiting for your OK; while one waits, Home says so and **MCP** shows a count.',
        '**Integrations** is a pop-up with every key and outside service in groups: Speed, Code, Work tracking, Alert channels, Hosting and cloud, Server and AI.',
      ],
    },
  ],
}
