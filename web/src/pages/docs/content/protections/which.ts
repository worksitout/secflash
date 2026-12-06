// Docs page "Which one to pick": the tools on the Protections page that do the same job, compared
// pair by pair (facts from core/protection_catalogue.py and core/protections.py).
// Uses: the DocPage type. Used by: ./index (Protections group).
import type { DocPage } from '../types'

export const WHICH_PROTECTION_PAGE: DocPage = {
  id: 'which-protection',
  label: 'Which one to pick',
  summary: 'The tools that do the same job, side by side, and when each one fits.',
  keywords:
    'compare choose crowdsec fail2ban tailscale wireguard cloudflare coraza turnstile arcjet dependabot renovate push protection gitleaks b2 storage box healthchecks uptimerobot',
  blocks: [
    {
      id: 'pairs',
      title: 'One of each pair',
      level: 2,
      paras: [
        'Several tools on the Protections page do the same job. One of each pair is enough, and the pop-up of each names the other.',
      ],
    },
    {
      id: 'ban',
      title: 'CrowdSec or fail2ban',
      level: 2,
      body: [
        { p: 'Both block addresses that keep failing to log in over [[SSH]].' },
        {
          table: {
            head: ['', 'fail2ban', 'CrowdSec'],
            rows: [
              ['Memory', 'About 30 MB', 'About 150 MB'],
              ['Parts to run', 'One', 'Two'],
              ['Commands to set up', '2', '3'],
              [
                'Blocks',
                'An address after it failed on your server',
                'The same, and addresses that already attacked other servers',
              ],
              ['Runs on', 'Any Debian or Ubuntu server', 'The server SecFlash runs on'],
            ],
          },
        },
        {
          p: 'Pick fail2ban on a small server or on a server without SecFlash. Pick CrowdSec when the 150 MB is free and you want known attackers blocked before their first try.',
        },
        {
          p: 'Switch on SSH keys only first. With it, a guessed password gets nobody in. The steps for all three are in [Guides: logging in to the server](/docs/guide-login).',
        },
      ],
    },
    {
      id: 'tunnel',
      title: 'Tailscale or WireGuard',
      level: 2,
      body: [
        { p: 'Both take SSH off the public internet.' },
        {
          table: {
            head: ['', 'Tailscale', 'WireGuard'],
            rows: [
              ['Account', 'Needed, at Tailscale', 'None'],
              ['Cost', 'Free plan for personal use', 'Free'],
              [
                'Setup',
                'One command per device, then log in',
                'Keys and a settings file by hand on each side',
              ],
              ['You rely on', 'Tailscale’s service to connect your devices', 'Your own machines'],
            ],
          },
        },
        {
          p: 'Pick Tailscale when you want it working today. Pick WireGuard when you want no outside company involved and are comfortable editing settings files. [Reaching the dashboard](/docs/reach-dashboard) also covers Headscale and Nebula.',
        },
        {
          p: 'Whichever you pick, keep an SSH session open until a login over the tunnel works, and know where your host’s web console is.',
        },
      ],
    },
    {
      id: 'web-firewall',
      title: 'Cloudflare or your own web firewall',
      level: 2,
      body: [
        {
          table: {
            head: ['', 'Cloudflare', 'Coraza'],
            rows: [
              [
                'Where it runs',
                'On Cloudflare’s network, in front of your server',
                'Inside Caddy, on your server',
              ],
              [
                'Setup',
                'Move the domain’s [[name servers]] to Cloudflare',
                'Build Caddy with the plugin, add the rule set, tune it for a week',
              ],
              ['Floods of traffic', 'Absorbed before they reach you', 'Reach your server'],
              ['Your traffic', 'Passes through Cloudflare', 'Stays on your server'],
              ['Cost', 'Free plan', 'Free'],
            ],
          },
        },
        {
          p: 'Pick Cloudflare unless you have a reason to keep traffic away from a third party. Pick Coraza when you do, when you already run Caddy, and when you have the time to read what it blocks.',
        },
        {
          p: 'Note: Cloudflare’s bot blocking can stop SecFlash’s scans too. [When a host blocks the scanner](/docs/host-firewall-blocks) has the fix.',
        },
      ],
    },
    {
      id: 'other-pairs',
      title: 'The other pairs',
      level: 2,
      table: {
        head: ['Job', 'Pick this', 'Or this, when'],
        rows: [
          [
            'Stop bots on forms',
            'Turnstile, for a form or two',
            'Arcjet, when you also want rate limits per route in your code',
          ],
          [
            'Pull requests for package fixes',
            'Dependabot, when the repo is on GitHub',
            'Renovate, when it is on GitLab or Bitbucket, or you want updates grouped',
          ],
          [
            'Keep keys out of the repo',
            'Push protection, on a public repo',
            'The Gitleaks hook, on a private repo without the paid add-on. Both together work too.',
          ],
          [
            'A place for backups',
            'Backblaze B2, for the free 10 GB',
            'Hetzner Storage Box, when the server is at Hetzner',
          ],
          [
            'Be told when everything is down',
            'Healthchecks.io, for the server SecFlash runs on',
            'UptimeRobot, for your sites as seen from another network. They cover different things, so use both.',
          ],
        ],
      },
    },
  ],
}
