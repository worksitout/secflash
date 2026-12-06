// Docs pages "What you get alerted about" and "Alert rules": every alert kind with when it fires
// and whether a new install has it on, then the switches, numbers and rules that hold for all, and
// how an admin changes the words of an alert (Alerts, Message text).
// Facts follow api/app/services/alert_topics.py and alerts.py, lib/alertKinds and pages/alerts.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const ALERTS_PAGE: DocPage = {
  id: 'alerts',
  label: 'What you get alerted about',
  summary: 'Every alert SecFlash can raise, when it fires and whether a new install has it on.',
  keywords:
    'alert notify notification app down back up slow server certificate domain expiring leaked key detection hijacked defaced critical medium issue worse came back score dropped threat hole disk memory cpu updates reboot backup container image script subdomain changed hosting cloud mcp approval github paused assigned test alert still open',
  blocks: [
    {
      id: 'kinds',
      title: 'The alerts',
      level: 2,
      body: [
        {
          p: 'Every alert is listed on the **Alerts** page. An admin switches each kind on or off on **Alerts**, **What to alert on**. The table follows the groups there.',
        },
        {
          shot: {
            id: 'alerts-what-to-alert-on',
            alt: 'Alerts, What to alert on: the channels alerts are sent to with a Test button on the connected ones, then the alert groups from Uptime to SecFlash itself with how many of each are on.',
          },
        },
        {
          table: {
            head: ['Alert', 'When it fires', 'New install'],
            rows: [
              ['**Uptime**', '', ''],
              [
                'App down',
                'The app failed 3 uptime checks in a row. Sent at once, also in quiet hours.',
                'On',
              ],
              ['App back up', '2 good checks in a row after it was down.', 'On'],
              [
                'App is slow',
                '3 checks in a row each took longer than the time you set (2000 ms at first). The app still counts as up.',
                'Off',
              ],
              [
                'Server down',
                'A server stopped answering the uptime check. Sent at once, also in quiet hours.',
                'On',
              ],
              ['Server back up', 'The server answers again.', 'On'],
              [
                'Heartbeat missed or failed',
                'A [heartbeat](/docs/heartbeats) got no call past its grace, or the job reported a failure.',
                'On',
              ],
              ['Heartbeat back', 'The first call after a heartbeat was down.', 'On'],
              ['**Keys and break-ins**', '', ''],
              [
                'Leaked key',
                'A check found a secret key that anyone can read, for example in the JavaScript your pages load.',
                'On',
              ],
              [
                'Detection on the box',
                'The host watch saw something new on the server SecFlash runs on, such as a new login key, account or open port. One alert per rule per hour. A critical one is sent at once, also in quiet hours.',
                'On',
              ],
              [
                'Site looks hijacked or defaced',
                'The [site content watch](/docs/site-watch) found a sign of it. One alert per issue, when it starts. A critical one is sent at once, also in quiet hours.',
                'On',
              ],
              ['**Issues**', '', ''],
              [
                'New critical issue',
                'One alert per check run, with the new critical issues in it.',
                'On',
              ],
              [
                'New medium issue',
                'One alert per check run, naming up to 5 of the new medium issues.',
                'Off',
              ],
              ['Issue got worse', 'An issue rose to critical.', 'On'],
              ['Issue came back', 'A fixed issue was found again.', 'On'],
              [
                'Score dropped',
                'A score fell by 10 points or more between two reports (15 for Speed).',
                'Off',
              ],
              ['**Threats**', '', ''],
              [
                'Attacked in the wild and you run it',
                'A new public hole affects a version you run and is being used in attacks. Once per threat.',
                'On',
              ],
              [
                'Critical hole in something you run',
                'A new critical hole affects a version you run. Once per threat.',
                'On',
              ],
              [
                'New hole in a library you use',
                'Any other new hole in a package of your apps. Once, and again if it later turns critical or is used in attacks.',
                'Off',
              ],
              ['New hole in server software', 'The same for software on a server.', 'Off'],
              ['**Server**', '', ''],
              ['Disk filling up', 'A disk is fuller than the percent you set (90 at first).', 'On'],
              ['Memory running out', 'Memory use is over the percent you set (90).', 'On'],
              [
                'CPU load',
                'Over the last 15 minutes the server was busier than the percent you set (90).',
                'Off',
              ],
              [
                'New server issue',
                'A server audit found a critical or medium issue the last audit did not.',
                'Off',
              ],
              [
                'Automatic security updates turned off',
                'They were on at an earlier look and are off now.',
                'On',
              ],
              [
                'Automatic updates stopped running',
                'They are on, and their last good run is more than 3 days ago.',
                'On',
              ],
              [
                'Security updates waiting over 7 days',
                'A security update has waited more than 7 days to be installed.',
                'On',
              ],
              [
                'Reboot waiting over 7 days',
                'A system update installed more than 7 days ago is waiting for a restart of the server.',
                'On',
              ],
              [
                'Backup too old or missing',
                'The last good backup is older than the hours set on the backups row of the server page (36 at first), or its record is gone.',
                'On',
              ],
              [
                'Newer container image',
                'Diun reported a newer release of an image SecFlash runs. One alert per image per version.',
                'On',
              ],
              ['**Expiry**', '', ''],
              [
                'Certificate problem',
                'The [[certificate]] is invalid, or expires within the days you set (14).',
                'On',
              ],
              [
                'Domain expiring',
                'The domain registration ends within the days you set (30).',
                'On',
              ],
              ['**Changes**', '', ''],
              [
                'New third-party script',
                'A page loads a script from an outside address it did not load before.',
                'Off',
              ],
              [
                'New subdomain',
                'A name under your domain that SecFlash had not seen, from the attack surface check or the daily look at certificate logs. One alert per look lists every new name, and a name is told once. The first look at a domain stays quiet. See [New names](/docs/inventory#new-names).',
                'On',
              ],
              [
                'App changed',
                'The hourly look saw a new outside script host, a new certificate issuer, moved [[DNS]] or a removed security header. One alert per look.',
                'Off',
              ],
              [
                'Hosting setting changed',
                'A firewall rule or a watched setting in a connected hosting account differs from the check before.',
                'Off',
              ],
              [
                'New cloud issue',
                'A check of a connected hosting account found a critical or medium issue the last check did not.',
                'Off',
              ],
              ['**SecFlash itself**', '', ''],
              [
                'MCP approval waiting',
                'A coding agent called a tool over [[MCP]] that is set to Ask first. The call waits under **Settings**, **MCP**, **Approvals**, and expires after 24 hours.',
                'On',
              ],
              [
                'GitHub issues or reviews paused',
                'An app’s repo turned public, so SecFlash paused opening GitHub issues and writing pull request reviews there.',
                'On',
              ],
            ],
          },
        },
      ],
    },
    {
      id: 'names-in-the-list',
      title: 'Names in the Alerts list',
      level: 2,
      paras: [
        'The Alerts list and a channel’s rule group some of these under one name. The four threat alerts are **Threat affects you**. Disk, memory and CPU are **Server health**. The four alerts about updates and reboots are **Server updates**. An approval that waits is **MCP approval**.',
        'Three more alerts are set elsewhere. **Assigned to you** appears in your own Alerts list when someone gives you an issue. The **Test alert** on a timer and the **Still open** reminder are switched on at the top of the Alerts page: see [Test alert, repeats and reminders](/docs/test-alert).',
      ],
    },
  ],
}

export const ALERT_RULES_PAGE: DocPage = {
  id: 'alert-rules',
  label: 'Alert rules',
  summary:
    'Switch alert kinds on and off, set their numbers, change the words of an alert, and the rules every kind follows.',
  keywords:
    'what to alert on switch group tick number percent days milliseconds reset to default first report quiet info same alert 24 hours counted expected ignored snoozed message text words title wording rewrite placeholder preview reset all',
  blocks: [
    {
      id: 'switches',
      title: 'Switch kinds on and off',
      level: 2,
      body: [
        {
          p: 'Open **Alerts**, **What to alert on** in the page’s own sidebar. It is there for admins. Each group is one line that says what is on. Tick a group’s box to switch all of it, or open the group and tick single alerts. Press **Save**. A kind that is off here is off for every channel.',
        },
        { p: 'Six alerts have a number you can change:' },
        {
          table: {
            head: ['Alert', 'Number', 'At first', 'Range'],
            rows: [
              ['App is slow', 'Milliseconds an answer may take', '2000', '300 to 9000'],
              ['Disk filling up', 'Percent full', '90', '50 to 99'],
              ['Memory running out', 'Percent used', '90', '50 to 99'],
              ['CPU load', 'Percent, over 15 minutes', '90', '50 to 99'],
              ['Certificate problem', 'Days before it expires', '14', '1 to 60'],
              ['Domain expiring', 'Days before it ends', '30', '1 to 90'],
            ],
          },
        },
        {
          p: '**Reset to default** puts the switches and numbers on **What to alert on** back to what a new install has, after you confirm. Your alert channels and their keys stay as they are.',
        },
      ],
    },
    {
      id: 'message-text',
      title: 'Change the words of an alert',
      level: 2,
      paras: [
        'Open **Alerts**, **Message text**. It is there for admins. It lists every message SecFlash sends, in the groups of **What to alert on**, then the test alert and the reminders. Open a group to see its messages, each with its title and message.',
        'A word in curly brackets, such as `{app}` or `{issue}`, is filled in when the alert goes out: the app’s name, the issue’s title. Click one under the fields to put it where your cursor is. The preview beside the fields shows the alert with example values as you type. Press **Save**. Every channel gets the new words from the next alert on.',
        'Some words in curly brackets must stay, so the alert still says which app, server or issue it is about. The line under the fields names them, and SecFlash won’t save a message without them. To write a curly bracket itself, type it twice.',
        'A changed message says **Changed from the default**. **Reset to default** puts that one back, and **Reset all** puts every message back after you confirm. The link into SecFlash at the end of each alert is added when it is sent and is the same for every message.',
      ],
    },
    {
      id: 'every-kind',
      title: 'Rules for every kind',
      level: 2,
      list: [
        'An app’s first report fills the issue list quietly. App down is the one alert it can send.',
        'Info issues stay in the issue list and send no alert.',
        'The same alert again within 24 hours (same kind, app, issue and title) is counted on the first one, which then reads "3 times" with the time of the last. App down, Server down and their back-up alerts, critical detections, critical signs of a hijacked site, MCP approvals and tests always go out as their own alert.',
        'An issue you marked as expected, ignored or snoozed sends no alerts.',
      ],
    },
    {
      id: 'mute-app',
      title: 'Mute one app',
      level: 2,
      paras: [
        'For a noisy staging app, an admin opens **App settings**, **General**, **Alerts** and picks **Muted until I turn it off**, **Muted for 1 day**, **Muted for 1 week** or **Muted until a date and time**. The app’s alerts still show on the **Alerts** page, marked "not sent (app muted)", and no channel gets them. Overview says **Alerts muted** while it lasts.',
        'App down and back up still go out, so a mute never hides an outage. Tick **Mute App down and back up too** to silence those as well. Test alerts are never muted.',
      ],
    },
  ],
}
