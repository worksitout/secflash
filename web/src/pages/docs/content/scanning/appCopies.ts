// Docs page "Previews and copies": Duplicate (a new app with the same settings), Change address
// (the same app at a new address) and previews (short-lived copies at a staging or pull request
// address). Facts follow AppSettingsBlocks, ChangeAddressDialog, PreviewsBlock, rowActions,
// lib/previews.ts, api/app/services/previews.py and the MCP and CLI preview_url options.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const APP_COPIES_PAGE: DocPage = {
  id: 'app-copies',
  label: 'Previews and copies',
  summary:
    'Duplicate an app, move it to a new address, or check a staging or pull request preview against the live app.',
  keywords:
    'duplicate copy clone change address move domain staging second region preview previews pull request pr vercel netlify preview patterns allowed preview addresses expires keep 7 more days compared with ci preview-url run_scan',
  blocks: [
    {
      id: 'which',
      title: 'Which one to use',
      level: 2,
      table: {
        head: ['You want to', 'Use'],
        rows: [
          [
            'Check a second site with the same settings (a second region, a long-lived staging site)',
            '**Duplicate**',
          ],
          [
            'Keep the app and its history when the site moved to a new address',
            '**Change address**',
          ],
          [
            'Check a short-lived staging or [[pull request]] address against the live app',
            'A **preview**',
          ],
        ],
      },
    },
    {
      id: 'duplicate',
      title: 'Duplicate an app',
      level: 2,
      paras: [
        '**Duplicate** is in the menu on the app’s row on the Apps page and under **App settings**, **General**, **Duplicate app**. It opens the Add app pop-up filled in. Type the new address. The name starts as "<name> (copy)" and the project stays the same.',
        'The copy takes the app’s settings: pages to scan (moved to the new address), website and repo scan scope, the repo and branch, the test login and the custom request header (their secrets stay encrypted), schedule and ports, API files, load test defaults, DKIM selectors, preview patterns, and the alert channel rules that list the app. It starts its own issues, reports and uptime history. GitHub issues start switched off on the copy, so one repo does not get every issue twice.',
        'Note: when a member duplicates an app, the copy takes the name, project and DKIM selectors. An admin fills in the rest in App settings.',
      ],
    },
    {
      id: 'change-address',
      title: 'Change an app’s address',
      level: 2,
      paras: [
        'When the same site moves (a new domain, `www` in place of the bare domain, a new port), an admin uses **Change address** under **App settings**, **General**, **Name and address**.',
        'Pages to scan and the app’s issues move to the new address. Each issue’s timeline says so, and the next report keeps it open or marks it fixed. Uptime checks the new address within a minute and its history runs on as one line. The first report at the new address sends no score drop alert against the old one. The custom request header is sent to the new address from then on, and the pop-up can remove it.',
        'Note: the change waits while a report of the app is queued or running.',
        'Note: over [[MCP]], an agent with an admin’s Full access token can change the address with `update_app_settings`. The app then waits as pending until an admin approves the new address on the Apps page.',
      ],
    },
    {
      id: 'previews',
      title: 'Previews',
      level: 2,
      paras: [
        'A preview is a short-lived copy of an app at a staging or pull request address, such as `pr-12-myapp.vercel.app`. Use it to run attack-style checks against a copy, or to check a pull request’s preview from [[CI]] before you merge.',
        'A preview shows under its app on the Apps page with a tag such as "Preview · expires in 5 days". It takes the app’s settings as Duplicate does. It is checked when you, your coding agent or CI start a report on it. Its alerts go out once an alert channel rule picks the preview.',
      ],
    },
    {
      id: 'preview-patterns',
      title: 'Allowed preview addresses',
      level: 2,
      body: [
        {
          p: '**App settings**, **Previews**, **Preview patterns** (admins only) lists the addresses this app’s previews may use, one host pattern per line. **A preview lives** sets how many days a new preview is kept (1 to 30, 7 by default).',
        },
        { code: 'myapp-*.vercel.app\npr-*.staging.example.com' },
        {
          list: [
            '`*` stands for one or more letters, digits or dashes inside one part of the name, between two dots. `myapp-*.vercel.app` matches `myapp-git-main-team.vercel.app`.',
            'A pattern has one `*` at most, next to a fixed part. Write `myapp-*.vercel.app`, since `*.vercel.app` would match every Vercel project.',
            'After the `*` part, the domain has at least two parts, as in `pr-*.staging.example.com`.',
            'A pattern without `*` is one exact host.',
          ],
        },
        {
          p: 'A preview whose host matches a pattern starts at once, also when your coding agent or CI makes it over MCP. The pattern is your approval in advance. Any other address made over MCP waits as a pending preview until you approve it on the Apps page. Patterns are set in the dashboard.',
        },
      ],
    },
    {
      id: 'preview-new',
      title: 'Make a preview',
      level: 2,
      table: {
        head: ['From', 'How'],
        rows: [
          [
            'The dashboard',
            '**New preview** in the menu on the app’s row, or under **App settings**, **Previews**, **Previews of this app**. A member can make one at an address that matches a pattern.',
          ],
          [
            'MCP',
            '`run_scan` with `app_id` and `preview_url`. SecFlash makes the preview, or reuses the one at that address, and scans it with the checks that only read.',
          ],
          [
            'CI',
            '`secflash-cli scan --app <the live app> --preview-url <the preview address>`. See [Running from CI](/docs/ci).',
          ],
        ],
      },
    },
    {
      id: 'preview-compare',
      title: 'Compared with the app',
      level: 2,
      paras: [
        'A preview’s report has a block **Compared with <app>**: the issues the preview has and the app lacks, and the reverse. CI fails on the first list, so a pull request that adds a critical issue the live site does not have is held back.',
      ],
    },
    {
      id: 'preview-expiry',
      title: 'Expiry',
      level: 2,
      paras: [
        'The daily cleanup deletes a preview once it expires, with its issues and reports. **Keep 7 more days** pushes the expiry back (admins, or the person who made the preview), to at most 30 days from now.',
        'Note: from the dashboard a preview can run the attack-style checks with the usual warning. Over MCP they run for a token with the danger-zone permission, on a preview that was made in the dashboard.',
      ],
    },
  ],
}
