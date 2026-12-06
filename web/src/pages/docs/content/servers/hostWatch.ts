// Docs pages "Host watch and Detections" (what the watch looks at between audits, the Detections
// page, alerts and timing) and "Each detection" (every SF-DET code with its severity, what is
// usually fine and what to look at closer).
// Uses: the DocPage type. Used by: ./index (Servers group).
import type { DocPage } from '../types'

export const HOST_WATCH_PAGE: DocPage = {
  id: 'host-watch',
  label: 'Host watch and Detections',
  summary:
    'What SecFlash watches on its own server between audits, and what to do with a detection.',
  keywords:
    'host watch detections monitoring mark as expected new ssh key account sudo cron systemd port login alert quiet hours schedules',
  blocks: [
    {
      id: 'what',
      title: 'What the host watch looks at',
      level: 2,
      paras: [
        'Between audits, the host watch looks at This server every minute: who can log in, what starts by itself, which ports listen, who logged in over [[SSH]], and how hard the server works and how much it sends. From each look it keeps only hashes, fingerprints, counts and addresses.',
        'The first look records what is there. After that, each change becomes a row under **Monitoring**, **Detections**, with what changed, how sure the signal is and what to check. Most rows are your own work: a deploy, an install or an update.',
        '[Each detection](/docs/detections) lists every row the watch can make.',
      ],
      shots: [
        {
          id: 'detections-page',
          alt: 'Monitoring, Detections on the New tab: five rows, each with its SF-DET code, what changed, the server, when, and its severity, above the period, search and severity filters.',
        },
      ],
    },
    {
      id: 'expected',
      title: 'Mark your own work as expected',
      level: 2,
      paras: [
        'When a row is your own work, press **Mark as expected**. The row moves to **Expected** in the **Show** list and the same key, port or file content stays quiet from then on. **Bring back** undoes it.',
      ],
    },
    {
      id: 'alerts',
      title: 'Alerts',
      level: 2,
      paras: [
        'Detections alert through **Detection on the box**, one alert per rule per hour. Critical ones are sent at once, also in quiet hours. The switch is on **Alerts**, **What to alert on**, group **Keys and break-ins**.',
      ],
    },
    {
      id: 'not-yours',
      title: 'If a detection is not yours',
      level: 2,
      paras: [
        'Undo the change, change the passwords and keys of the server, and look at what else changed around that time.',
      ],
    },
    {
      id: 'timing',
      title: 'Timing',
      level: 2,
      paras: [
        'Change the timing, or turn the watch off, under **Monitoring**, **Schedules**, row **Host watch**: every 1, 5, 10, 15 or 30 minutes, or every hour.',
      ],
    },
  ],
}

const HEAD = ['Code', 'Detection', 'Severity', 'Usually fine', 'Look closer']

export const DETECTIONS_PAGE: DocPage = {
  id: 'detections',
  label: 'Each detection',
  summary: 'Every row the host watch can put under Monitoring, Detections, and how to judge it.',
  keywords:
    'SF-DET detection codes ssh key root account sudo pam cron systemd preload port failed logins new address log cpu miner data sent outbound',
  blocks: [
    {
      id: 'read',
      title: 'Read a row',
      level: 2,
      paras: [
        'Each row under **Monitoring**, **Detections** carries one of the codes below. “Usually fine” is your own work: press **Mark as expected** on the row, as [Host watch and Detections](/docs/host-watch#expected) describes. “Look closer” is what to check when nobody you trust made the change.',
        'Two words in the tables: [[sudo]] is what gives an account admin rights, and [[cron]] and systemd start programs by themselves.',
      ],
    },
    {
      id: 'accounts',
      title: 'Accounts and access',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          [
            'SF-DET-101',
            'New SSH key can log in',
            'Critical',
            'You, a teammate or a deploy tool added it. Compare: `ssh-keygen -lf ~/.ssh/id_ed25519.pub`',
            'Nobody knows the key. Remove its line from the account’s `authorized_keys` file.',
          ],
          [
            'SF-DET-102',
            'Account with [[root]]’s user ID',
            'Critical',
            'Almost never.',
            "Always. See it: `grep ':0:' /etc/passwd`. Lock it: `sudo usermod -L name`",
          ],
          [
            'SF-DET-103',
            'New account',
            'Medium if it can log in, else info',
            'A package added an account for itself.',
            'It can log in and nobody created it. Check: `getent passwd name`',
          ],
          [
            'SF-DET-104',
            'Account changed',
            'Medium',
            'You changed a password.',
            'A service account got a password or a login shell.',
          ],
          [
            'SF-DET-105',
            'Account joined an admin group',
            'Medium',
            'You gave a teammate admin rights.',
            'You did not add it. List: `getent group sudo docker`',
          ],
          [
            'SF-DET-106',
            'Sudo rules changed',
            'Critical',
            'An installer added a file under `/etc/sudoers.d`.',
            'It has `NOPASSWD` or `ALL` for the wrong account. Check: `sudo visudo -c`',
          ],
          [
            'SF-DET-107',
            'Login rules (PAM) changed',
            'Medium',
            'A login package was installed or updated.',
            'A line loads a module you do not know. Check: `sudo dpkg -V | grep pam`',
          ],
        ],
      },
    },
    {
      id: 'autostart',
      title: 'Things that run by themselves',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          [
            'SF-DET-201',
            'Cron job added or changed',
            'Medium',
            'A package added it, or you ran `crontab -e`.',
            'It runs a program you do not know.',
          ],
          [
            'SF-DET-202',
            'Systemd service added or changed',
            'Medium',
            'A deploy, install or update.',
            'You do not know the program in `ExecStart`. Read it: `systemctl cat name`',
          ],
          [
            'SF-DET-203',
            'Systemd timer added or changed',
            'Medium',
            'A deploy, install or update.',
            'It starts a service you do not know. List: `systemctl list-timers --all`',
          ],
          [
            'SF-DET-204',
            'Library preloaded into every program',
            'Critical',
            'A tracing tool you installed.',
            'Anything else. Read `cat /etc/ld.so.preload`, find the owner: `dpkg -S path`',
          ],
        ],
      },
    },
    {
      id: 'network',
      title: 'Network',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          [
            'SF-DET-301',
            'New listening port',
            'Medium on a public address, info on a private one',
            'A container or service you started.',
            'You do not know the program. Find it: `sudo ss -ltnp`',
          ],
        ],
      },
    },
    {
      id: 'logins',
      title: 'Logins and logs',
      level: 2,
      body: [
        {
          table: {
            head: HEAD,
            rows: [
              [
                'SF-DET-401',
                'Many failed SSH logins from one address',
                'Info',
                '20 or more in 10 minutes. Daily on an SSH port open to the internet.',
                'A login followed. Check: `last -a | head`',
              ],
              [
                'SF-DET-402',
                'SSH logins tried for many user names',
                'Info',
                '10 or more names from one address in 10 minutes. Also daily.',
                'A login followed.',
              ],
              [
                'SF-DET-403',
                'SSH login from a new address',
                'Medium',
                'You or a teammate on a new network, or a deploy from a CI service.',
                'Nobody logged in then. Check: `who`, then `last -a | head`',
              ],
              [
                'SF-DET-404',
                'Root login from a new address',
                'Critical',
                'You, from a new place.',
                'Not you. Change root’s password and remove unknown keys from `/root/.ssh/authorized_keys`.',
              ],
              [
                'SF-DET-405',
                'SSH login after many failed tries',
                'Critical',
                'You mistyped, or a script with an old password kept failing.',
                '10 or more failed tries, then a login you cannot explain: a guessed password.',
              ],
              [
                'SF-DET-406',
                'Log file got shorter',
                'Medium',
                'You emptied it, or old logs are deleted without a copy.',
                'Nobody touched the logs. Look: `ls -l /var/log/auth.log* /var/log/wtmp*`',
              ],
              [
                'SF-DET-407',
                'Root login from a new address with a known key',
                'Medium',
                'You on a new connection.',
                'Not you. Remove that key from `/root/.ssh/authorized_keys` and make a new one.',
              ],
            ],
          },
        },
        {
          p: 'A new address for SF-DET-403, SF-DET-404 and SF-DET-407 is one with no login in the last 90 days.',
        },
      ],
    },
    {
      id: 'load',
      title: 'Load and traffic',
      level: 2,
      table: {
        head: HEAD,
        rows: [
          [
            'SF-DET-501',
            'Process pinning the CPU',
            'Medium',
            'A build, backup, scan or real traffic: 90% of one core or more for 15 minutes.',
            'You do not know the process. Find it with `top` or `docker stats`. Coin miners look like this.',
          ],
          [
            'SF-DET-502',
            'Far more data sent than usual',
            'Info',
            'A first backup, restore or large download: 3 times the busiest rate of the last 14 days, and at least 500 MB in one look.',
            'Nothing you know was sending. See: `sudo ss -tnp`',
          ],
          [
            'SF-DET-503',
            'New long-lived outbound connection',
            'Info',
            'A new database, queue, tunnel or monitoring service: open 30 minutes to a network new for this server.',
            'You do not know the program or the address. Look it up: `whois ADDRESS`',
          ],
          [
            'SF-DET-504',
            'New outbound SSH connection',
            'Info',
            'Your own SSH session, tunnel, backup or git operation.',
            "You do not know which account opened it. Find it: `sudo ss -tnp | grep ':22'`",
          ],
        ],
      },
    },
  ],
}
