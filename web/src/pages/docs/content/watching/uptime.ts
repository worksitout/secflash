// Docs pages "Uptime" and "When SecFlash itself is down": how apps and servers are checked every
// minute, when one counts as down, and the outside heartbeat to Healthchecks.io.
// Facts follow worker/jobs/uptime.py (the Gatus config), core/uptime.py, api/app/routes/uptime.py
// and the heartbeat card in lib/integrations.ts.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const UPTIME_PAGE: DocPage = {
  id: 'uptime',
  label: 'Uptime',
  summary: 'How SecFlash checks that your apps and servers answer, and when one counts as down.',
  keywords:
    'uptime down up outage check every minute status code redirect timeout slow response time schedules server ssh port certificate domain expiry firewall block page false alarm',
  blocks: [
    {
      id: 'apps',
      title: 'Apps',
      level: 2,
      paras: [
        'SecFlash requests each app’s address every minute.',
        'An app is up when the connection worked and the [[status code]] was under 400. A redirect counts as up. A check fails on no connection, a status of 400 or higher, or no answer within 10 seconds. After 3 failed checks in a row, about 3 minutes, the app is down. After 2 good checks in a row it is up again. The uptime percentage is the share of the time the app was up.',
        'A slow answer under 10 seconds counts as up. Its response time is kept and shown on the app’s **Uptime and SSL** page. The separate alert **App is slow** fires when 3 checks in a row take longer than the time you set.',
        'An admin can make the check less frequent for one app or server under **Monitoring**, **Schedules**, **Uptime**: every 1, 2, 5, 10, 15 or 30 minutes. At 30 minutes, an outage is reported after 90 minutes.',
      ],
    },
    {
      id: 'servers',
      title: 'Servers',
      level: 2,
      paras: [
        'Each server you added gets a plain connection to its [[SSH]] port every minute. If that port was closed at the last audit, a web port is used. The same rule of 3 failed and 2 good checks applies.',
        'The server SecFlash runs on is watched from outside by Healthchecks.io. [When SecFlash itself is down](/docs/secflash-down) has the setup.',
      ],
    },
    {
      id: 'expiry',
      title: 'Certificates and domains',
      level: 2,
      paras: [
        '[[certificate|Certificate]] and domain expiry are checked once an hour by a separate check, so an expiring certificate raises its own issue and alert while the site stays up. Once a certificate has expired, browsers refuse the site, so the uptime check fails too.',
      ],
    },
    {
      id: 'firewall',
      title: 'When a firewall answers in place of the site',
      level: 2,
      paras: [
        'When an app looks down, SecFlash requests its address once more itself. If the answer is a [[firewall]]’s block page, the site is there and refused a robot, so the app stays up in SecFlash and you get no false alarm.',
      ],
    },
  ],
}

export const SECFLASH_DOWN_PAGE: DocPage = {
  id: 'secflash-down',
  label: 'When SecFlash itself is down',
  summary: 'Healthchecks.io watches SecFlash from outside and tells you when its server goes down.',
  keywords:
    'heartbeat healthchecks ping hc-ping server down secflash down outside period grace HEARTBEAT_URL',
  blocks: [
    {
      id: 'heartbeat',
      title: 'Set up the heartbeat',
      level: 2,
      body: [
        {
          p: 'Healthchecks.io watches SecFlash from outside, so you hear about it when the server SecFlash runs on goes down. SecFlash sends it a signal every 5 minutes, and Healthchecks.io emails you when the signals stop. Its free plan covers 20 checks.',
        },
        {
          steps: [
            'Sign up at `https://healthchecks.io`.',
            'Click **Add Check**. Name it `secflash`, set **Period** to 5 minutes and **Grace** to 10 minutes, and save.',
            'Copy the check’s ping URL. It starts with `https://hc-ping.com/`.',
            'In SecFlash, open the menu under your name at the bottom of the sidebar, choose **Integrations**, then **Server** on the left, and open the **Healthchecks.io** card.',
            'Paste the URL, press **Save**, then **Test**.',
          ],
        },
        {
          p: 'Healthchecks.io sends email by default. To get the message on your phone too, add Telegram or another channel under Integrations on healthchecks.io.',
        },
        {
          p: 'Note: the address can also be set as `HEARTBEAT_URL` in `.env`. The one saved under Integrations wins when both are set.',
        },
      ],
    },
  ],
}
