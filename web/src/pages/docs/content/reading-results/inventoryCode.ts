// Docs page "Routes, AI and package health": Inventory's Routes list (OWASP Noir's routes against
// what the scans reached and the OpenAPI file), its AI list (SDKs, models, agent frameworks, agent
// tools with their tags, MCP servers) and the Health column on Dependencies (OpenSSF Scorecard,
// off until an admin turns it on). Facts follow worker/jobs (code_noir, code_openapi, code_ai,
// threats/health), api/app/services (inventory_routes, inventory_ai, package_health) and
// pages/app (InventoryRoutes, InventoryAi, InventoryDependencies), pages/settings/PackageHealthCard.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const INVENTORY_CODE_PAGE: DocPage = {
  id: 'inventory-code',
  label: 'Routes, AI and package health',
  summary:
    'How much of your app the scans reached, the AI your code uses, and how healthy your packages are.',
  keywords:
    'routes route coverage noir openapi spec reached not reached parameters ai models sdk agent tools mcp servers scorecard openssf package health low health maintained signed releases code review',
  blocks: [
    {
      id: 'routes',
      title: 'Routes',
      level: 2,
      body: [
        {
          p: '**Routes** in an app’s Inventory lists every address your code answers, with its parameters and the file and line that declares it. The code scan reads them from your [[repo]] with OWASP Noir. Noir only reads the files: it sends nothing to your site, and its AI helper stays off.',
        },
        {
          p: 'SecFlash then compares that list with what the scans of the live site asked for: the pages the visit opened, the calls your JavaScript made, the pages the logged-in visit read, and the addresses where a scan found an issue. A visit that only reads pages never counts for an address that changes data.',
        },
        {
          table: {
            head: ['Part of the list', 'What it shows'],
            rows: [
              ['Reached by the scan', 'How many of the routes in your code a scan asked for.'],
              [
                'Reached, by part of the app',
                'The same count for each part of your app, such as `/v1/orders` or `/admin`.',
              ],
              [
                'Why routes were not reached',
                'The first reason that fits each route: it answered 404, the code asks for a login, it changes data, it is a logout or payment page the logged-in visit never opens, or nothing links to it.',
              ],
              [
                'Not in openapi.json',
                'Routes your code has that your [[OpenAPI file]] doesn’t list. These are easy to forget when you review or protect your API.',
              ],
              [
                'Only in openapi.json',
                'Operations the file lists that no code declares: renamed or removed routes, or routes your code builds while it runs.',
              ],
            ],
          },
        },
        {
          p: 'When routes need a login and the app has none, the list links to **App settings**, **Test login**. With a test login, the logged-in visit reaches more of your app.',
        },
      ],
    },
    {
      id: 'ai',
      title: 'AI in the code',
      level: 2,
      body: [
        {
          p: '**AI** lists the AI your code uses, read from the files the code scan already reads. Versions come from your [[lockfile]], and a package counts once your code imports it.',
        },
        {
          defs: [
            [
              'AI SDKs',
              'The libraries that call a model, such as the Vercel AI SDK or the OpenAI SDK.',
            ],
            [
              'Models',
              'Model names written in the code, with who makes them. A model set from a setting when the app starts shows the setting’s name.',
            ],
            ['Agent frameworks', 'Libraries that run agents, such as LangGraph or CrewAI.'],
            ['Agent tools', 'The functions your code lets a model call.'],
            ['MCP servers', 'The [[MCP]] servers listed in the agent config files in your repo.'],
          ],
        },
        {
          p: 'An agent tool gets a tag only when its code shows it: **Personal data** (it reads a table of people or fields like email), **Changes data** (it writes to a database or sends a change to a service), **Money** (a payment service), **Sends out** (email, text messages, chat) and **Reaches the internet** (it fetches an address).',
        },
        {
          p: 'A tool that fetches any address it is given is an issue, SF-SEC-781: the model fills in that address, and text the model reads can steer it to your own network. Issues about agent config files (SF-SEC-718 to 720) show on the same list.',
        },
        {
          p: 'The line at the top says how many items are new since the code scan before.',
        },
      ],
    },
    {
      id: 'health',
      title: 'Package health',
      level: 2,
      body: [
        {
          p: 'The **Health** column on **Dependencies** shows the OpenSSF Scorecard score of the project behind each package, from 0 to 10, with what stands out: whether changes are reviewed, releases are signed and the project is still maintained.',
        },
        {
          table: {
            head: ['Dot', 'Score'],
            rows: [
              ['Green', '7 or more'],
              ['Orange', '4 to 7'],
              ['Red', 'Under 4. These packages are under **Low health**.'],
            ],
          },
        },
        {
          p: 'Scorecard is an outside service, so the column is off until an admin turns it on in **Settings**, **Advanced**, **Package health**. Once on, SecFlash asks npm and PyPI where each package’s code lives, once a day, and sends those repo addresses to api.securityscorecards.dev. Nothing about your apps goes with them. Turn it off and nothing more is sent.',
        },
        {
          p: '**Not on a public registry** means npm or PyPI doesn’t know the package, which is usual for your own private packages.',
        },
      ],
    },
  ],
}
