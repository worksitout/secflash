// Docs pages "Every setting" (the Settings sections: Account, General, Users, Trash,
// Notifications, Appearance, Advanced, Logs, with each setting's default) and "Settings in
// .env" (the variables in the install folder's .env file).
// Uses: the DocPage type. Used by: ./index (Reference).
import type { DocPage } from '../types'

const HEAD = ['Setting', 'Default', 'What it changes']

export const SETTINGS_PAGE: DocPage = {
  id: 'settings',
  label: 'Every setting',
  summary: 'Each setting under Settings, with its default and what it changes.',
  keywords:
    'settings options defaults account general users trash notifications appearance advanced logs theme text size retention backups pdf metrics leaked keys image scans quiet hours rate limit test alert',
  blocks: [
    {
      id: 'where-settings-are',
      title: 'Where settings are',
      level: 2,
      paras: [
        '**Settings** is in the menu under your name, at the bottom of the sidebar. One app’s settings are in **App settings**, the timings of background checks under **Monitoring**, **Schedules**, and the alert kinds under **Alerts**, **What to alert on**. The values in the file `.env` are on [Settings in .env](/docs/env-settings).',
      ],
    },
    {
      id: 'account',
      title: 'Account',
      level: 2,
      body: [
        {
          p: 'Each person’s own. The same page has two-factor login, recovery codes and sessions; see [Your account](/docs/your-account).',
        },
        {
          table: {
            head: HEAD,
            rows: [
              [
                '**Name**',
                'Empty',
                'The name shown on issues in place of your email. Up to 60 characters',
              ],
              ['**Email**', 'From sign-up', 'The address you log in with'],
              [
                '**Password**',
                'From sign-up',
                '12 characters or more. A change logs out your other sessions',
              ],
              [
                '**Sign in with** your provider',
                'Not linked',
                'Links your account to the sign-in provider an admin set up',
              ],
            ],
          },
        },
      ],
    },
    {
      id: 'general',
      title: 'General',
      level: 2,
      body: [
        { p: 'For admins.' },
        {
          table: {
            head: HEAD,
            rows: [
              [
                '**Backups**: Backup password',
                'None',
                '8 characters or more. Once it is saved, **Back up now** makes a backup file and one is made each night. See [Back up and restore SecFlash](/docs/backup-restore)',
              ],
              [
                '**Data retention**: Keep raw report data',
                '90 days',
                '30 days, 90 days, 180 days, 1 year or Forever. See [How long things are kept](/docs/data-retention)',
              ],
            ],
          },
        },
      ],
    },
    {
      id: 'users',
      title: 'Users',
      level: 2,
      body: [
        { p: 'For admins. See [People and roles](/docs/users-roles).' },
        {
          table: {
            head: HEAD,
            rows: [
              ['**Role**, on an invite and on a user’s row', 'Member', 'Member or Admin'],
              [
                '**Sign in with your provider**: Issuer URL, Client ID, Client secret',
                'Empty',
                'With all three saved, the provider’s button shows on the login page. See [Single sign-on](/docs/sign-in-provider)',
              ],
              [
                '**Sign in with your provider**: Button label',
                'The provider’s name',
                'The text on the login button. Up to 60 characters',
              ],
            ],
          },
        },
      ],
    },
    {
      id: 'trash',
      title: 'Trash',
      level: 2,
      paras: [
        'For admins. Deleted apps, projects and reports wait here for 30 days. **Restore** brings one back, and **Delete forever** removes it at once.',
      ],
    },
    {
      id: 'notifications',
      title: 'Notifications',
      level: 2,
      body: [
        {
          p: 'For admins. Each connected channel under **Where alerts go** has **Test** and **Edit rule**:',
        },
        {
          table: {
            head: HEAD,
            rows: [
              [
                '**Apps**',
                'All apps, new ones included',
                'Which apps the channel gets alerts about',
              ],
              ['**Alert kinds**', 'Every kind that is on', 'Which kinds the channel gets'],
              [
                '**Lowest severity sent**',
                'Any severity',
                'Medium and up, or Critical only. Alerts without a severity always pass',
              ],
              [
                '**Quiet hours**',
                'Off',
                'Holds alerts between two times and sends them as one message afterwards',
              ],
              ['**Rate limit**', '0 (no limit)', 'One message per this many minutes, up to 1,440'],
            ],
          },
        },
        {
          p: 'Site down, server down, critical detections and critical signs of a hijacked site are sent at once, whatever the rule says. Each channel sends up to 10 alerts of one kind a day, and the rest of that kind as one summary when the day ends.',
        },
        {
          table: {
            head: HEAD,
            rows: [
              [
                '**When nobody reacts**: Send a critical alert again if nobody opened it',
                'After 4 hours',
                'Off, or after 1, 4, 12 or 24 hours. The wait doubles each time, up to 3 repeats',
              ],
              [
                '**When nobody reacts**: Second channel for repeats',
                'None',
                'One more channel that gets the repeats',
              ],
            ],
          },
        },
        {
          p: 'The test alert every 7, 14, 30 or 90 days and the reminder for a critical issue that stays open are switched on at the top of **Alerts**, **What to alert on**. Both are off by default. See [Set up a channel](/docs/alert-channels) and [Test alert, repeats and reminders](/docs/test-alert).',
        },
      ],
    },
    {
      id: 'appearance',
      title: 'Appearance',
      level: 2,
      body: [
        { p: 'Saved in your browser.' },
        {
          table: {
            head: HEAD,
            rows: [
              ['**Theme**', 'Dark', 'Dark, Light or System'],
              ['**Text size**', 'Default', 'Small, Default or Large. Changes all text and spacing'],
            ],
          },
        },
      ],
    },
    {
      id: 'advanced',
      title: 'Advanced',
      level: 2,
      body: [
        { p: 'For admins.' },
        {
          shot: {
            id: 'settings-advanced',
            alt: 'Settings on Advanced: the Image scans, Leaked keys, Report PDFs and Metrics endpoint cards, each with its switch or fields.',
          },
        },
        {
          table: {
            head: HEAD,
            rows: [
              [
                '**Image scans**: Deep image scans',
                'Off',
                'Code scans also read the libraries, keys and settings inside your base images',
              ],
              [
                '**Leaked keys**',
                'Off',
                'Sends each key a scan finds to the service that issued it, to see if it still works. The issue then says Still works, Revoked or Not checked',
              ],
              ['**Report PDFs**: Name in the PDF header', '“SecFlash”', 'Up to 60 characters'],
              ['**Report PDFs**: Paper', 'A4', 'A4 or Letter'],
              ['**Report PDFs**: Logo', 'None', 'A PNG of up to 200 KB'],
              [
                '**Metrics endpoint**',
                'Off',
                'A token turns on `/api/metrics`. See [Metrics for Prometheus](/docs/metrics)',
              ],
            ],
          },
        },
      ],
    },
    {
      id: 'logs',
      title: 'Logs',
      level: 2,
      paras: [
        'Everything that happened, newest first, with a search field and filters for type, who, person and app. **Export** downloads the filtered log as CSV or JSON.',
      ],
    },
  ],
}

export const ENV_SETTINGS_PAGE: DocPage = {
  id: 'env-settings',
  label: 'Settings in .env',
  summary: 'The values in the file .env in the install folder, and what each changes.',
  keywords:
    'env .env environment variables SECFLASH_BASE_URL HTTP_BIND HTTPS_BIND HEARTBEAT_URL UPLOAD_MAX_MB LOOKALIKE_NAMESERVERS SITE_LIST_URL COMPOSE_PROFILES SECFLASH_SECRET_KEY ports domain',
  blocks: [
    {
      id: 'change-a-value',
      title: 'Change a value',
      level: 2,
      body: [
        {
          p: 'The installer writes `.env` in the install folder. Open it in a text editor, change the line, then run this in the same folder:',
        },
        { code: 'sudo docker compose up -d' },
      ],
    },
    {
      id: 'variables',
      title: 'The variables',
      level: 2,
      table: {
        head: ['Variable', 'Default', 'What it changes'],
        rows: [
          [
            '`SECFLASH_BASE_URL`',
            '`https://` and your domain',
            'SecFlash’s public address, used in alert links and for the sign-in',
          ],
          [
            '`HTTP_BIND`, `HTTPS_BIND`',
            '`80`, `443`',
            'The [[port|ports]] SecFlash listens on. `127.0.0.1:8088` and `127.0.0.1:8443` when another web server sits in front, `127.0.0.1:3007` and `127.0.0.1:3008` on a server installed without a domain',
          ],
          [
            '`HEARTBEAT_URL`',
            'Empty (off)',
            'An outside ping address. Used when the Healthchecks.io card in **Integrations** is empty',
          ],
          [
            '`UPLOAD_MAX_MB`',
            '`200`',
            'The largest file one upload may be (a repo zip, a mobile build file). 1 to 2000',
          ],
          [
            '`LOOKALIKE_NAMESERVERS`',
            '`1.1.1.1,9.9.9.9`',
            'The [[DNS]] services the lookalike domains check asks',
          ],
          [
            '`SITE_LIST_URL`',
            'Empty (off)',
            'The download address of a list of malware addresses for the site content watch',
          ],
          [
            '`COMPOSE_PROFILES`',
            'Empty',
            '`crowdsec`, `diun` or both, to start those optional services',
          ],
          [
            '`SECFLASH_SECRET_KEY` and the other values the installer wrote',
            'Random',
            'Leave these as they are. `SECFLASH_SECRET_KEY` unlocks your saved keys and two-factor logins',
          ],
        ],
      },
    },
    {
      id: 'keep-a-copy',
      title: 'Keep a copy',
      level: 2,
      note: {
        tone: 'warning',
        text: 'Save a copy of `.env` in your password manager. Backups leave this file out, and a restore needs `SECFLASH_SECRET_KEY` to open your saved keys and two-factor logins.',
      },
    },
  ],
}
