// Docs page "Running from CI": secflash-cli and the GitHub Action (action.yml), the token it
// needs, the action's inputs, what it prints, the exit codes, a pull request's preview and running
// it without GitHub Actions.
// Uses: the DocPage type. Used by: ./index (Connecting and automation).
import type { DocPage } from '../types'

export const CI_PAGE: DocPage = {
  id: 'ci',
  label: 'Running from CI',
  summary: 'Start a report from a CI job and fail the build when it finds new issues.',
  keywords:
    'ci github action workflow pipeline deploy cli secflash-cli docker exit code build fail-on preview pull request token SECFLASH_TOKEN',
  blocks: [
    {
      id: 'what-it-does',
      title: 'What it does',
      level: 2,
      paras: [
        '`secflash-cli` starts a report on your running SecFlash from a [[CI]] job, waits for it and fails the build when the report has new issues. It calls SecFlash over [[MCP]] with a [[token]], so the token’s permissions and the limit of 5 scans an hour apply. It runs look-only checks.',
      ],
    },
    {
      id: 'set-it-up',
      title: 'Set it up',
      level: 2,
      body: [
        {
          steps: [
            'Under **Settings**, **MCP**, **Connect**, **Tokens**, press **Create a token**. In its **Permissions**, set `run_scan` to Allow. With Ask first, the build waits for an answer under **Settings**, **MCP**, **Approvals**, up to the wait time.',
            'Save the token as the repository secret `SECFLASH_TOKEN`. The CLI reads the token from that environment variable and never prints it.',
            'Add the workflow. **Settings**, **MCP**, **Connect**, **Connect a client**, **CI** shows it with your address filled in.',
          ],
        },
        {
          code: [
            'name: SecFlash',
            'on:',
            '  workflow_run:',
            '    workflows: ["Deploy"] # the name of your deploy workflow',
            '    types: [completed]',
            '    branches: [main]',
            '  schedule:',
            '    - cron: "0 6 * * 1" # Mondays 06:00 UTC',
            '  workflow_dispatch:',
            'jobs:',
            '  secflash:',
            "    if: github.event_name != 'workflow_run' || github.event.workflow_run.conclusion == 'success'",
            '    runs-on: ubuntu-latest',
            '    steps:',
            '      - uses: <the SecFlash repo>@main',
            '        env:',
            '          SECFLASH_TOKEN: ${{ secrets.SECFLASH_TOKEN }}',
            '        with:',
            '          secflash-url: https://secflash.example.com',
            '          app: https://shop.example.com',
            '          checks: headers,tls,email_dns',
            '          fail-on: critical',
            '          wait: 30m',
          ].join('\n'),
        },
        {
          p: 'The `uses` line names the SecFlash [[repo]] on GitHub, as owner and name. Copy that line from the **CI** entry or from the README in the SecFlash repo.',
        },
        {
          p: 'Note: GitHub’s runners connect from the internet, so SecFlash needs a public address.',
        },
      ],
    },
    {
      id: 'action-inputs',
      title: 'Action inputs',
      level: 2,
      table: {
        head: ['Input', 'Default', 'What it is'],
        rows: [
          ['`secflash-url`', 'required', 'Your SecFlash address'],
          ['`app`', 'required', 'The app’s id in SecFlash, or its address'],
          [
            '`checks`',
            'empty',
            'Comma list of look-only checks. Empty runs SecFlash’s default set',
          ],
          ['`fail-on`', '`critical`', '`critical`, `medium` or `none`'],
          ['`wait`', '`30m`', 'How long to wait for approval and the scan'],
          ['`preview-url`', 'empty', 'Scan a preview of the app at this address'],
          ['`json`', 'empty', 'Also write the result to this file'],
        ],
      },
    },
    {
      id: 'what-it-prints',
      title: 'What it prints',
      level: 2,
      paras: [
        'The score per group, the open issues, the issues that are new in this scan (found for the first time or back after a fix) and the link to the report. The first scan of an app counts every issue as new.',
      ],
    },
    {
      id: 'exit-codes',
      title: 'Exit codes',
      level: 2,
      table: {
        head: ['Code', 'Meaning'],
        rows: [
          ['0', 'Finished, with no new issues at or above `--fail-on`'],
          ['1', 'New issues at or above `--fail-on`'],
          [
            '2',
            'A wrong flag, SecFlash unreachable, or the scan failed, was cancelled or was refused (a pending app, the hourly limit)',
          ],
          ['3', 'The scan did not finish within `--wait`. It keeps running in SecFlash'],
          [
            '4',
            'The token may not do it: `run_scan` is blocked, the token is wrong or revoked, an Ask first call was not approved in time, or the preview address matches none of the app’s preview patterns',
          ],
        ],
      },
    },
    {
      id: 'pull-request-preview',
      title: 'A pull request’s preview',
      level: 2,
      paras: [
        'Add `preview-url` (CLI flag `--preview-url`) with the full address of the [[pull request]]’s [[preview deployment]], and keep `app` as the live app. The address must match one of the app’s patterns under **App settings**, **Previews**, **Preview patterns**. SecFlash makes a preview of the app at that address, or reuses the one already there, and `fail-on` then counts the issues the live app does not have. Before the live app has a finished report, every preview issue counts as new.',
      ],
    },
    {
      id: 'without-github-actions',
      title: 'Without GitHub Actions',
      level: 2,
      body: [
        { p: 'With Python 3.12:' },
        {
          code: [
            'pip install secflash-cli',
            'export SECFLASH_TOKEN=<token>',
            'secflash-cli scan --url https://secflash.example.com --app https://shop.example.com --fail-on critical --wait 30m',
          ].join('\n'),
        },
        {
          p: '`secflash-cli issues --url https://secflash.example.com --app https://shop.example.com` lists the open issues and starts nothing. Add `--severity critical` to filter, and `--json out.json` to write the result to a file. `--url` can also come from the environment variable `SECFLASH_URL`.',
        },
        { p: 'With [[Docker]] in place of Python, build the image once and run it:' },
        {
          code: [
            'docker build -t secflash-cli cli/',
            'docker run --rm -e SECFLASH_TOKEN secflash-cli scan --url https://secflash.example.com --app https://shop.example.com',
          ].join('\n'),
        },
      ],
    },
  ],
}
