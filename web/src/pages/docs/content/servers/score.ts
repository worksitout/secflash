// Docs page "The hardening score": the number on the Hardening audit card, what to fix first and
// the file watch line beside the score.
// Uses: the DocPage type. Used by: ./index (Servers group).
import type { DocPage } from '../types'

export const SERVER_SCORE_PAGE: DocPage = {
  id: 'server-first-audit',
  label: 'The hardening score',
  summary: 'What the number on the Hardening audit card means, and which findings to fix first.',
  keywords:
    'hardening score index lynis warning suggestion first audit read results file watch aide changed files authorized_keys cron',
  blocks: [
    {
      id: 'score',
      title: 'Read the score',
      level: 2,
      body: [
        {
          p: 'The [[hardening]] score is the number on the **Hardening audit** card of This server, shown as “62 / 100 hardening score”. It is the share of the Lynis hardening tests the server passes. A fresh Ubuntu server usually lands around 55 to 65, and a carefully hardened one around 80.',
        },
        {
          shot: {
            id: 'server-audit',
            alt: 'The Hardening audit card on a server’s page: the hardening score out of 100, the file watch line beside it, and the findings, each with its code and a Critical, Medium or Info badge.',
          },
        },
        {
          p: 'The list under the number matters more than the number. Each finding has a severity:',
        },
        {
          table: {
            head: ['Severity', 'What is in it'],
            rows: [
              [
                'Critical',
                'An open database, Docker API, Kubelet, Telnet, Ollama or Qdrant [[port]].',
              ],
              [
                'Medium',
                'Lynis warnings, [[SSH]] taking passwords, open admin panels and other risky ports, changed system files.',
              ],
              ['Info', 'Lynis suggestions, and a site answering on the bare IP.'],
            ],
          },
        },
      ],
    },
    {
      id: 'order',
      title: 'What to fix first',
      level: 2,
      body: [
        {
          steps: [
            'Everything critical: close the open port.',
            'SSH taking passwords, and root logging in over SSH.',
            'Automatic security updates switched off, which shows as a Lynis finding.',
            'The Lynis suggestions, a few at a time. Run the audit after each batch to see the score move.',
          ],
        },
        {
          p: '[Fix common findings](/docs/server-fixes) has the commands for the first three. A fixed finding leaves the list at the next audit.',
        },
      ],
    },
    {
      id: 'file-watch',
      title: 'The file watch line',
      level: 2,
      body: [
        {
          p: 'Next to the score, the card says “File watch: 3 changed since the last audit.” The first inside audit records a fingerprint of the system’s settings, programs, startup files, login keys and scheduled jobs. Each later audit compares with the one before and lists what was added, removed or changed. Each audit becomes the reference for the next, so there is nothing to reset.',
        },
        { p: 'Most changes are your own.' },
        {
          table: {
            head: ['Usually fine', 'Look closer'],
            rows: [
              [
                'Programs in `/usr/bin` or `/usr/sbin` right after updates ran.',
                'Changed programs such as `sudo`, `ssh` or `ls` with no updates around that time.',
              ],
              [
                'Files in `/etc` that you edited, or that a package you installed added.',
                'A new or changed `authorized_keys` file you did not touch.',
              ],
              [
                'New files in `/boot` after an upgrade.',
                'New files in `/etc/cron.d` or `/var/spool/cron` that you did not create.',
              ],
              ['', 'New users in `/etc/passwd`.'],
            ],
          },
        },
        { p: 'To see whether updates ran around the time of a change:' },
        { code: String.raw`grep -h " upgrade \| install " /var/log/dpkg.log | tail -20` },
        {
          p: 'If a change in the right-hand column has no explanation, treat the server as possibly broken into. Change its SSH keys and passwords from another machine, look at who logged in with `last -a`, and consider rebuilding the server from backups.',
        },
        {
          p: 'Between audits, the [host watch](/docs/host-watch) looks at the same server every minute.',
        },
      ],
    },
  ],
}
