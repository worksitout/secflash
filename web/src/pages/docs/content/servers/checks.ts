// Docs pages "Outside and inside checks" (what a server audit does, check by check, and its
// schedule) and "Turn on the inside checks" (new and older installs, switching them off).
// Uses: the DocPage type. Used by: ./index (Servers group).
import type { DocPage } from '../types'

export const SERVER_CHECKS_PAGE: DocPage = {
  id: 'server-checks',
  label: 'Outside and inside checks',
  summary:
    'What a server audit looks at from the internet, and what it reads on the server itself.',
  keywords:
    'server audit ports ssh host key bare ip ipv6 uptime lynis aide trivy packages reboot containers accounts keys machine health schedule',
  blocks: [
    {
      id: 'run',
      title: 'Run an audit',
      level: 2,
      paras: [
        'A server audit has two parts. The outside checks look at a server the way anyone on the internet can, without logging in. They run on every server you add. The inside checks read the server’s own files. They cover the server SecFlash is installed on, which the **Servers** page lists as **This server**.',
        'To run an audit, open **Servers**, pick a server and press **Run audit**. The outside checks take about a minute and the inside checks a few minutes. Add another server with **Add server**: a name, its host or IP address and its [[SSH]] port.',
        'An audit sends no attacks, tries no passwords, reads no password hashes and changes nothing on the server.',
      ],
    },
    {
      id: 'outside',
      title: 'Outside checks, on every server',
      level: 2,
      body: [
        {
          table: {
            head: ['Check', 'What it does'],
            rows: [
              [
                'Risky open ports',
                'Tries to connect to each [[port]] that should stay closed to the internet: databases, the Docker API, Remote Desktop, admin panels such as n8n and Portainer, and AI tools such as Ollama, Qdrant and Jupyter. The web ports 80 and 443 and the SSH port are expected.',
              ],
              [
                'All common ports',
                'Tries about 1,100 ports. An unexpected open port is info. A port that was closed at the last audit is medium.',
              ],
              [
                'SSH login methods',
                'Asks the SSH server which ways to log in it offers, without trying a password. Reports logins by password.',
              ],
              [
                'SSH algorithms',
                'Reads which encryption methods the SSH server offers. Broken ones are medium, weaker ones info.',
              ],
              [
                'SSH host key',
                'Remembers the key the server identifies itself with. A change means the server was reinstalled, or something else answers at this address.',
              ],
              [
                'Site on the bare IP',
                'Requests `http://<ip>/` with no host name. A page there can mean the app is reachable around Cloudflare or another firewall in front of it.',
              ],
              [
                'IPv6',
                'Tries the same ports on the server’s IPv6 address and reports any that answer there and not on IPv4.',
              ],
              [
                'Uptime',
                'Every minute, a plain connection to each server you added. **Server down** and **Server back up** alerts need no setup.',
              ],
            ],
          },
        },
        {
          p: 'Note: a [[firewall]] that blocks port scans may start blocking SecFlash’s address after the “All common ports” check.',
        },
        {
          p: 'Note: the outside checks of This server use its public address. Before a domain is set, an audit of This server runs the inside checks.',
        },
      ],
    },
    {
      id: 'inside',
      title: 'Inside checks, on This server',
      level: 2,
      body: [
        {
          table: {
            head: ['Check', 'What it reads'],
            rows: [
              [
                'Lynis',
                'About 300 tests of SSH, users and passwords, the firewall, updates, system settings, file permissions, logging and running services. It gives the [hardening score](/docs/server-first-audit), warnings and suggestions.',
              ],
              [
                'AIDE',
                'Fingerprints of system files. It lists which files were added, removed or changed since the last audit.',
              ],
              [
                'Unpatched packages',
                'The installed Debian or Ubuntu packages against a list of security fixes. Holes that have a fix count. High and critical ones get a row per package, and any on CISA’s list of holes used in attacks is critical.',
              ],
              [
                'Reboot and end of support',
                'Whether the server is waiting for a restart after a system update, and the date the system’s free security updates end.',
              ],
              [
                'Containers',
                'Risky settings of each [[container]]: privileged mode, a mounted Docker socket or whole disk, powerful capabilities, host network or host processes, root user, no memory limit, logs that are not rotated, repeated restarts and out-of-memory kills.',
              ],
              [
                'Ports inside against outside',
                'What listens on the server and what Docker publishes, each public one then tried from outside. With Hetzner or DigitalOcean connected under **Integrations**, the table also uses the rules of that host’s firewall.',
              ],
              [
                'Accounts and SSH keys',
                'Extra accounts with full admin rights, empty passwords, who can act as admin without a password, the members of the sudo and docker groups, and each SSH key that can log in, by fingerprint.',
              ],
              [
                'Machine health',
                'Every minute: memory, swap, load, each disk and the biggest containers.',
              ],
            ],
          },
        },
        {
          p: 'Note: the first audit downloads the list of security fixes, which takes about 1.6 GB of disk.',
        },
        {
          p: 'On an install where the inside checks are missing, [Turn on the inside checks](/docs/server-inside-checks) has the steps.',
        },
      ],
    },
    {
      id: 'schedule',
      title: 'Audit on a schedule',
      level: 2,
      paras: [
        'The **Schedule** card on a server’s page runs the audit **Daily**, **Weekly** or **Monthly**, starting after the first audit you run yourself. Turn on the **New server issue** alert to hear about a critical or medium issue that a scheduled audit finds.',
      ],
    },
  ],
}

export const SERVER_INSIDE_PAGE: DocPage = {
  id: 'server-inside-checks',
  label: 'Turn on the inside checks',
  summary: 'The inside checks on a new install, on an older one, and how to switch them off.',
  keywords: 'host-audit lynis aide setup install enable disable token inside checks off',
  blocks: [
    {
      id: 'new-install',
      title: 'On a new install',
      level: 2,
      paras: [
        'On a new install the inside checks are already on. Open **Servers**, pick **This server** and press **Run audit**. The inside results show on the **Hardening audit** card.',
        'The inside checks read the server’s files and the list of running programs. They need no password and no key. They cannot change, add or delete a file, and cannot start or stop a [[container]].',
      ],
    },
    {
      id: 'older-install',
      title: 'On an older install',
      level: 2,
      body: [
        { p: 'An install from before the inside checks existed needs one update.' },
        {
          p: '1. In the folder SecFlash is installed in, pull the update and run the installer again. It keeps your `.env` file and adds the one missing line.',
        },
        { code: 'git pull && ./install.sh' },
        {
          p: '2. Check that the service named host-audit is running. Its status should say “running”.',
        },
        { code: 'docker compose ps host-audit' },
        { p: '3. Open **Servers**, pick **This server** and press **Run audit**.' },
      ],
    },
    {
      id: 'switch-off',
      title: 'Switch them off',
      level: 2,
      body: [
        { code: 'docker compose stop host-audit\ndocker compose rm -f host-audit' },
        {
          p: 'The outside checks keep working, and the server’s page says “Inside checks are off”. To keep them off after an update, set `HOST_AUDIT_TOKEN=` (empty) in `.env`.',
        },
        {
          p: 'Note: turning the inside checks off also stops the [host watch](/docs/host-watch), the [updates and backup watch](/docs/updates-backup-watch) and the Verify of every protection that is read from the server’s files.',
        },
      ],
    },
  ],
}
