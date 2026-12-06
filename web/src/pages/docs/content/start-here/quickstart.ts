// Docs pages "Your first report" (add an app, run a report, read it, re-check one issue) and
// "The first hour" (the repo, an alert channel, a test alert, the server audit, the schedules).
// Uses: ../types. Used by: ./index (Start here group).
import type { DocPage } from '../types'

export const QUICKSTART_PAGE: DocPage = {
  id: 'quickstart',
  label: 'Your first report',
  summary: 'Add a site, run a report, read it and re-check one fixed issue.',
  keywords: 'quickstart first scan first report add app new report run report re-check begin start',
  blocks: [
    {
      id: 'first-report',
      title: 'Run it',
      level: 2,
      body: [
        {
          steps: [
            'Open **Apps** and press **Add app**. Pick **Site only** and type the address. The name fills in from it. Uptime monitoring starts now. Scanning starts with your first report.',
            'Press **New report**. Step one picks what to check: **Website** is ticked, and **Code** when the app has a [[repo]]. Press **Next**. Step two lists the exact checks, with the ones that only read already ticked. The foot of the pop-up shows how many checks are picked and about how long they take.',
            'Press **Run report**. The report opens at once and fills in as each check finishes.',
            'Read it from the top: the overall score, a summary in a few sentences, **Fix first** with up to three issues, then a tab for each group that ran (Security, Exposure, Speed, Email and domain) with its open issues and their fixes.',
            'Fix one issue, open it and press **Re-check**. Only that issue’s check runs again and says whether the problem is gone.',
          ],
        },
        { p: 'The report stays under **Reports** in the sidebar.' },
        {
          shot: {
            id: 'add-app',
            alt: 'The Add app pop-up with five choices, one under the other: Site and repo, Site only, Repo only, Repo zip and Mobile build.',
          },
        },
        {
          shot: {
            id: 'report-summary',
            alt: 'The top of a finished report: the overall score of 72 out of 100 with how many issues to fix now, fix soon and good to know, a four-line summary, and Fix first listing three issues with their SF codes.',
          },
        },
      ],
    },
    {
      id: 'other-kinds',
      title: 'The other kinds of app',
      level: 2,
      paras: ['**Add app** has four more choices.'],
      table: {
        head: ['Choice', 'What it adds'],
        rows: [
          [
            '**Site and repo**',
            'An address and its GitHub repo. The site checks and the code scan run on one app. Admins only.',
          ],
          [
            '**Repo only**',
            'A GitHub repo with no website. The code scan runs on it. Admins only.',
          ],
          ['**Repo zip**', 'Code that is not on GitHub, uploaded as a zip.'],
          ['**Mobile build**', 'An `.apk` or `.ipa` file.'],
        ],
      },
    },
    {
      id: 'two-checks',
      title: 'Two checks to set up first',
      level: 2,
      paras: [
        '**Lighthouse report** (speed) runs with your own Google [[API key]]. Add it under **Integrations**, **Speed**, **Google**. **Integrations** is in the menu under your name, bottom left.',
        '**Code scan** runs once a repo is linked to the app. See [Connect the repo](/docs/connect-repo).',
      ],
    },
  ],
}

export const FIRST_HOUR_PAGE: DocPage = {
  id: 'first-hour',
  label: 'The first hour',
  summary: 'Five things to set up after the first report.',
  keywords:
    'setup after install github token alert channel test alert server audit schedule scheduled reports weekly',
  blocks: [
    {
      id: 'before',
      title: 'Where to find them',
      level: 2,
      paras: [
        '**Integrations** and **Settings** are in the menu under your name, bottom left. All five steps need an admin.',
      ],
    },
    {
      id: 'connect-repo',
      title: '1. Connect the repo',
      level: 2,
      body: [
        {
          steps: [
            'On GitHub, make a fine-grained [[token]]: **Only select repositories** (pick your apps’ repos) and, under **Repository permissions**, **Contents: Read-only**.',
            'In **Integrations**, **Code**, **GitHub**, paste the token, press **Save**, then **Test**.',
            'Link each app to its [[repo]] in the card’s app list.',
            'Run **New report** with **Code** ticked.',
          ],
        },
        {
          p: 'GitLab, Bitbucket and zip uploads are covered in [Connect the repo](/docs/connect-repo).',
        },
      ],
    },
    {
      id: 'alert-channel',
      title: '2. Add an alert channel',
      level: 2,
      paras: [
        'Every alert is listed on the **Alerts** page. A channel also sends it to you. In **Integrations**, **Alert channels**, set up one card: Slack, Discord or Microsoft Teams under **Alerts to team chat**, PagerDuty under **On-call paging**, or Email, ntfy, Telegram or Webhook under **Alerts by email, push and webhook**. Each card has the steps to get its key and a **Test** button. [Set up a channel](/docs/alert-channels) has the detail.',
      ],
    },
    {
      id: 'test-alert',
      title: '3. Send a test alert',
      level: 2,
      paras: [
        'A test alert checks that a message reaches you. Open the **Alerts** page and press **Send test alert**. Your connected channels get one plain message, and a note says what each channel did. Check that it arrived on the device where you read alerts.',
        'To send one on a timer, tick **Send a test alert every** at the top of **What to alert on** on the same page and pick how many days. See [Test alert, repeats and reminders](/docs/test-alert).',
      ],
    },
    {
      id: 'audit-server',
      title: '4. Audit the server',
      level: 2,
      paras: [
        'Open **Servers**, pick **This server** and press **Run audit**. The outside checks take about a minute, the inside checks a few minutes. Results show under **Hardening audit**.',
        'A new install also looks at this server every minute for new [[SSH key|SSH keys]], accounts, [[sudo]] rules (who may act as administrator) and listening [[port|ports]]. What it sees is under **Monitoring**, **Detections**.',
      ],
    },
    {
      id: 'schedules',
      title: '5. Check the schedules',
      level: 2,
      list: [
        'Reports: **App settings**, **Scanning**, **Schedule and ports**, **Scheduled reports**. A new app is set to **Weekly**. Pick **Daily**, **Weekly**, **Monthly** or **Off**. The schedule starts after the first report you run yourself.',
        'Server audits: the **Schedule** card on the server’s page, **Audit this server**.',
        'Everything else on a timer: **Monitoring**, **Schedules**.',
      ],
    },
  ],
}
