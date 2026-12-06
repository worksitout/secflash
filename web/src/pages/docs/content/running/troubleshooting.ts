// Docs pages "When it doesn’t work" (what is running, a scan that never finishes, alerts that
// don't arrive, sign-in trouble, an unreachable dashboard) and "Remove SecFlash" (undoing what
// install.sh, docker-compose.yml and the backup setup put on the machine).
// Uses: ../types. Used by: ./index (Running SecFlash group).
import type { DocPage } from '../types'

const PS = `cd /opt/secflash
sudo docker compose ps`

const LOG = 'sudo docker compose logs --tail 100 api'

const APPLY = 'sudo docker compose up -d'

const DOWN = `cd /opt/secflash
sudo docker compose down -v --rmi all`

const ZAP_IMAGE = `sudo docker image ls zaproxy/zap-stable
sudo docker image rm <IMAGE ID>`

const TIMER_OFF = `sudo systemctl disable --now secflash-backup.timer
sudo rm /etc/systemd/system/secflash-backup.service /etc/systemd/system/secflash-backup.timer
sudo systemctl daemon-reload
sudo rm -rf /var/lib/secflash /root/.secflash-restic-password`

const FOLDER = 'sudo rm -rf /opt/secflash'

const SWAP = `sudo swapoff /swapfile
sudo rm /swapfile`

export const TROUBLESHOOTING_PAGE: DocPage = {
  id: 'troubleshooting',
  label: 'When it doesn’t work',
  summary:
    'What to look at when a scan hangs, an alert is missing, a login fails or the dashboard is gone.',
  keywords:
    'troubleshooting problem error stuck scan never finishes alerts not arriving cannot sign in locked out dashboard unreachable logs docker compose ps',
  blocks: [
    {
      id: 'running',
      title: 'What is running',
      level: 2,
      body: [
        { p: 'Connect to the server over [[SSH]] and run:' },
        { code: PS },
        {
          p: 'Eight services should be listed as running: `postgres`, `api`, `worker`, `worker-light`, `gatus`, `web`, `zap-control` and `host-audit`. For one that is missing or restarting, read its log, with its name at the end:',
        },
        { code: LOG },
        {
          p: 'Note: `/opt/secflash` stands for the folder you cloned SecFlash into. On your own computer, leave out `sudo`.',
        },
      ],
    },
    {
      id: 'scan-never-finishes',
      title: 'A scan that never finishes',
      level: 2,
      fold: true,
      body: [
        {
          p: 'Open the report and press **Run details** to see each check, its state and its log. There are three usual causes:',
        },
        {
          list: [
            '**It is waiting its turn.** SecFlash runs one heavy tool at a time (the browser or ZAP). A report behind another report waits in the queue, and its page says its place.',
            '**It is running a long check.** A ZAP scan runs for the minutes you picked (2 to 20, 10 by default).',
            '**A check was interrupted**, often because the server ran out of memory. It starts again by itself within 30 minutes.',
          ],
        },
        {
          p: '**Cancel** stops the report. **Retry** on a report with failed checks runs the same checks again.',
        },
      ],
    },
    {
      id: 'alerts-missing',
      title: 'Alerts that don’t arrive',
      level: 2,
      fold: true,
      body: [
        {
          steps: [
            'Open **Settings**, **Notifications** and press **Test** on the channel’s row. The answer says what happened: sent, not connected, or the error the channel gave. For email, that error comes from your mail server, and the mail settings are on the email card in **Integrations**.',
            'If the test arrives and real alerts don’t, open the **Alerts** page. Each alert shows per channel: sent, held for later (quiet hours or the [[rate limit]]), skipped by its rule, or not sent because the app is muted.',
            'Check that the kind is on under **Alerts**, **What to alert on**. A new install starts with these kinds off: Score dropped, New medium issue, New third-party script, App changed, App is slow, New server issue, New cloud issue and Hosting setting changed.',
          ],
        },
        {
          p: 'Note: a channel sends 10 alerts of one kind a day. The rest of that kind arrive as one summary when the day ends.',
        },
        { p: 'Note: PagerDuty pages for critical alerts and for an app or server that is down.' },
        {
          p: '[Will you hear about it?](/docs/alert-reach) covers the whole path from a finding to your phone.',
        },
      ],
    },
    {
      id: 'cant-sign-in',
      title: 'Can’t sign in',
      level: 2,
      fold: true,
      list: [
        '**“too many tries, wait 15 minutes”.** After 5 wrong passwords or codes in 15 minutes, the account and the [[IP address]] wait 15 minutes.',
        '**Forgot the password.** Press **Forgot password?** on the login page and set a new one with a [[recovery code]].',
        '**Lost the phone.** Type a recovery code in place of the 6-digit code, then move two-factor in **Settings**, **Account**.',
        '**Codes are refused but the phone is right.** Authenticator codes depend on the clock. Set the phone’s time to automatic.',
        '**The provider button says the account isn’t linked.** Log in with your password and link it under **Settings**, **Account**.',
        '**An invite link doesn’t work.** It was used, revoked or is older than 7 days. An admin presses **Resend** under **Settings**, **Users**.',
        '**Lost the phone and every recovery code.** On the server, run `docker compose exec api python -m app.reset_two_factor --user-id <id>` in the SecFlash folder. It prints a new authenticator entry and new recovery codes; the password stays.',
        '**A teammate lost the password, the phone and the recovery codes.** An admin removes the account under **Settings**, **Users** and sends a new invite. The person starts with a new account.',
      ],
    },
    {
      id: 'dashboard-unreachable',
      title: 'Dashboard unreachable',
      level: 2,
      fold: true,
      body: [
        {
          steps: [
            '**Is the web service up?** `sudo docker compose ps` should list `web` as running. If not: `sudo docker compose logs --tail 100 web`.',
            '**Is the api up?** The dashboard loads but shows errors when the api is down: `sudo docker compose logs --tail 100 api`. If the log names `SECFLASH_DEV_ALLOW_LOCAL`, remove that line from `.env`.',
            '**Does the domain point at the server?** The domain’s [[A record]] must hold the server’s address. With Cloudflare, the proxy must be off (grey cloud).',
            '**Are [[port|ports]] 80 and 443 open** in the host’s [[firewall]] and on the server?',
            '**Does the server host another website?** Then that site’s web server must forward your SecFlash domain to `127.0.0.1:8088`. The installer printed the line to add.',
            '**Is the disk full?** Run `df -h`. SecFlash’s own files take about 10 GB.',
          ],
        },
        { p: 'After a change to `.env`, apply it with:' },
        { code: APPLY },
      ],
    },
  ],
}

export const REMOVE_PAGE: DocPage = {
  id: 'remove',
  label: 'Remove SecFlash',
  summary: 'Take SecFlash and its data off the server, and tidy up what it used elsewhere.',
  keywords: 'remove uninstall delete everything docker compose down volumes swap file clean up',
  blocks: [
    {
      id: 'before',
      title: 'Before you start',
      level: 2,
      paras: [
        'Removing SecFlash deletes its database: every app, finding, report and saved key. If you may want the data later, download a backup file first ([Back up and restore SecFlash](/docs/backup-restore)) and keep your copy of `.env`.',
      ],
    },
    {
      id: 'steps',
      title: 'On the server',
      level: 2,
      body: [
        { p: '**1. Stop SecFlash and delete it with its database.**' },
        { code: DOWN },
        { p: '**2. Delete the ZAP image** (about 1.6 GB). Find its ID, then remove it.' },
        { code: ZAP_IMAGE },
        { p: '**3. Turn off the nightly copies to outside storage**, if you set them up.' },
        { code: TIMER_OFF },
        { p: '**4. Delete the folder**, `.env` included.' },
        { code: FOLDER },
        {
          p: '**5. Remove the swap file**, if the installer added `/swapfile` and nothing else on the server uses it. Then delete the line `/swapfile none swap sw 0 0` from `/etc/fstab`.',
        },
        { code: SWAP },
        {
          p: 'Note: on your own computer, steps 1, 2 and 4 are the whole removal. Leave out `sudo` and use the folder you cloned SecFlash into.',
        },
      ],
    },
    {
      id: 'elsewhere',
      title: 'Clean up elsewhere',
      level: 2,
      body: [
        {
          list: [
            '**Keys you made for SecFlash at other services**: the GitHub token, hosting account tokens, the Google API key, chat webhooks, the sign-in provider’s client. Revoke each one where you made it.',
            '**The outside heartbeat check** at Healthchecks.io, if you set one. Delete it there, so it stops reporting SecFlash as down.',
            '**The backups at your outside storage.** Delete them there if you no longer want them, with the key `/root/.ssh/storagebox` and its entry in `/root/.ssh/config`.',
            '**The DNS record** for the domain and the firewall rules for ports 80 and 443.',
            '**Docker**, if the installer installed it and nothing else on the server uses it.',
          ],
        },
        {
          p: 'The GitHub, Linear and Jira issues SecFlash opened stay where they are, with its comments on pull requests.',
        },
      ],
    },
  ],
}
