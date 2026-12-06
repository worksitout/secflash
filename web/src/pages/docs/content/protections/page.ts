// Docs page "The Protections page": what a protection is, the page's categories and filters, where
// a card's state comes from, the pop-up, and the same tools as rows on a server's page with Verify.
// Uses: the DocPage type. Used by: ./index (Protections group).
import type { DocPage } from '../types'

export const PROTECTIONS_PAGE: DocPage = {
  id: 'protections',
  label: 'The Protections page',
  summary:
    'The tools worth adding around your site, server, repo and domain, and how SecFlash confirms each one.',
  keywords:
    'protections harden verify verify all check now run audit cards categories filters cost free plan state on off needs attention unknown not in use',
  blocks: [
    {
      id: 'what',
      title: 'Checks and protections',
      level: 2,
      paras: [
        'A check reads your app or server and reports what is wrong. A protection changes something so the problem cannot happen: it installs security updates by itself, stops [[SSH]] taking passwords, or blocks addresses that keep guessing logins.',
        '**Protections** in the sidebar lists 27 outside tools and services, each on a card with its logo, what it does and what it costs. 26 are free or have a free plan. One is paid, and its card names an alternative with a free plan. Nobody paid to be listed, and SecFlash earns nothing when you sign up.',
        'SecFlash never installs or switches on a protection. You run the commands or sign up yourself, and SecFlash then confirms that the protection is on.',
      ],
      shots: [
        {
          id: 'protections-page',
          alt: 'The Protections page: the categories at the side, the search box with the For, Status and Cost filters, and the cards for your site from outside, one marked On for 2 of 3 apps.',
        },
      ],
    },
    {
      id: 'filters',
      title: 'Categories and filters',
      level: 2,
      paras: [
        'The list at the side has **Everything** and eight categories: **Your site from outside**, **Logging in to the server**, **The server itself**, **Containers**, **Your data**, **Your code and repo**, **Email and domain** and **Being told**.',
        'Above the cards are a search box and three filters:',
      ],
      table: {
        head: ['Filter', 'Choices'],
        rows: [
          ['**For**', 'Your site, Your server, Your code repo, Your domain and email'],
          ['**Status**', 'On, Off, Needs attention'],
          ['**Cost**', 'Fully free, Free plan, Paid'],
        ],
      },
    },
    {
      id: 'state',
      title: 'Where a card’s state comes from',
      level: 2,
      body: [
        {
          table: {
            head: ['Kind of tool', 'The state is'],
            rows: [
              [
                'A server tool (SSH keys only, fail2ban, CrowdSec, Tailscale, WireGuard, automatic security updates, ufw, AIDE, Diun, restic)',
                'The last Verify of the server SecFlash runs on.',
              ],
              [
                'Cloudflare, DMARC reports, DNSSEC',
                'What the newest report of each active app saw.',
              ],
              [
                'Dependabot, Push protection',
                'What the Cloud check last read in each repo linked to your GitHub connection.',
              ],
              ['Healthchecks.io', 'Whether its address is saved.'],
            ],
          },
        },
        {
          p: '**On** means every app or repo has it. **Off** means none has. In between, the card reads “On for 2 of 3 apps” and the pop-up lists which. For a server tool, **Needs attention** means it is partly set up: installed and not running, or one of two parts missing.',
        },
      ],
    },
    {
      id: 'popup',
      title: 'The pop-up',
      level: 2,
      paras: [
        'Click a card. **Where it stands** says why the state is not On and lists the apps or repos. **Set it up** has the steps, with a Copy button on every command. **What SecFlash does** says what SecFlash reads or alerts on once the tool is on. Where the tool needs an account, a button goes to the provider’s sign-up page. Where another tool does the same job, a link opens that one.',
        'Admins also get **Check now** on server tools and the two GitHub tools. It reads the state again and changes nothing. For a tool read from reports, run a new report.',
        'The guides in this part of the docs hold the same steps with more detail, starting at [Guides: your site from outside](/docs/guide-site). [Which one to pick](/docs/which-protection) compares the tools that do the same job.',
      ],
    },
    {
      id: 'server-page',
      title: 'The same tools on a server’s page',
      level: 2,
      paras: [
        'To reach a server’s page, open **Servers** in the sidebar and pick a server. It has two cards, **Protections** and **Harden your setup**, with the server tools as rows. Click a row for **How to turn on**, with the commands to run on the server. Then press **Verify** on the row, or **Verify all** on the card. Verify confirms what you turned on: the row shows what it saw and when, with one of these states:',
      ],
      list: [
        '**On** or **Off**. Verify reports On when it has seen it.',
        '**Unknown**: Verify could not see enough, for example because the inside checks are off or SSH did not answer.',
        '**Not in use**: one of two tools that do the same job, when the other one is running.',
        '**Can’t check here**: a setting that is read from the server’s files, on a server other than the one SecFlash runs on. On those servers Verify confirms from outside SSH keys only, strong SSH algorithms and whether SSH answers from the internet.',
      ],
    },
    {
      id: 'confirm',
      title: 'Confirm a fixed finding',
      level: 3,
      paras: [
        'A protection clears a server finding too. After Verify reads On, press **Run audit** on the same page and the matching finding leaves the list. [Fix common findings](/docs/server-fixes) has the commands for the usual ones.',
      ],
    },
  ],
}
