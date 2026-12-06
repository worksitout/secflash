// Docs page "Heartbeats": jobs with no web address (a backup, a cron job, a worker) that call
// SecFlash each time they run, how to add one, the ping address with /start and /fail, when one
// counts as late and down, the alerts, and the examples (cron, systemd, GitHub Actions).
// Facts follow api/app/services/heartbeats.py, worker/jobs/heartbeats.py and
// pages/monitoring/heartbeatText.ts.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

const URL = 'https://secflash.example.com/api/hb/hb_...'
const CURL = 'curl -fsS -m 10 --retry 5 -o /dev/null'

export const HEARTBEATS_PAGE: DocPage = {
  id: 'heartbeats',
  label: 'Heartbeats',
  summary: 'Get an alert when a backup, a cron job or a worker stops running.',
  keywords:
    'heartbeat ping cron crontab job backup worker queue systemd timer github actions missed late down grace start fail dead man switch check-in',
  blocks: [
    {
      id: 'what',
      title: 'What a heartbeat is',
      level: 2,
      paras: [
        'Some things have no web address that SecFlash could check: a nightly backup, a [[cron]] job, a queue worker. A heartbeat turns the check around. Each time the job runs, it calls its own ping address on SecFlash. When a call doesn’t come on time, you get an alert.',
        'A heartbeat belongs to a project. You can also link it to an app or a server, so its alerts name them.',
      ],
    },
    {
      id: 'add',
      title: 'Add a heartbeat',
      level: 2,
      steps: [
        'Open **Monitoring**, then **Heartbeats**, and press **Add heartbeat**. Only an admin can add one.',
        'Give it a name, such as `Nightly backup`, and pick its project. Pick an app or a server if it belongs to one.',
        'Set **Expected every** to how often the job runs, for example 1 day.',
        'Set **Grace** to how late a call may be before it counts as down, for example 1 hour. A job that runs for a while needs a grace longer than its run.',
        'Press **Create heartbeat**. SecFlash shows the ping address with examples. Copy it now: it is shown once.',
        'Add the call to your job, as in the examples below.',
      ],
      note: {
        tone: 'info',
        text: 'Lost the address? Open the heartbeat’s menu and choose **New ping address**. The old address stops working at once.',
      },
    },
    {
      id: 'address',
      title: 'The ping address',
      level: 2,
      paras: [
        'The address starts with your SecFlash address, then `/api/hb/` and a long random code. Anyone with the address can send a ping, so treat it as a [[secret]]. SecFlash keeps only a scrambled copy of the code and never writes it to its logs.',
        'A plain call means the job worked. Add `/start` to the end when the job starts, and `/fail` when it failed. A GET or a POST both work, and anything sent with the call is ignored.',
        'Other machines must be able to reach your SecFlash address. If you open SecFlash on `localhost` or through an [[SSH]] tunnel, they can’t. [The address you open](/docs/install#address) shows how to open SecFlash at your server’s own address.',
      ],
    },
    {
      id: 'states',
      title: 'When it counts as late and down',
      level: 2,
      defs: [
        ['No ping yet', 'It never got a call, or none since you resumed it. It never alerts.'],
        ['Up', 'The last call came within the expected time.'],
        ['Late', 'The next call is overdue, but still inside the grace. No alert yet.'],
        [
          'Down',
          'The call is overdue past the grace. Or the job called `/fail`. Or it called `/start` and no plain call came within the grace.',
        ],
        ['Paused', 'Calls are still counted, but it never alerts.'],
      ],
    },
    {
      id: 'alerts',
      title: 'Alerts',
      level: 2,
      paras: [
        'A heartbeat that turns down sends one alert, **Heartbeat missed or failed**. A call to `/fail` alerts within half a minute. The first call after that sends **Heartbeat back**.',
        'If the same heartbeat fails again within a day, the first alert counts it, so you don’t get a new message each time. Both alerts are topics on the [Alerts](/docs/alerts) page, under Uptime.',
      ],
    },
    {
      id: 'examples',
      title: 'Examples',
      level: 2,
      body: [
        {
          p: 'In each example, put your own ping address in place of the one shown. With [[cron]], the `&&` sends the call only when the job worked:',
        },
        {
          code: `0 3 * * * /usr/local/bin/backup.sh && ${CURL} ${URL}\n\n# With a start and a failure:\n0 3 * * * ${CURL} ${URL}/start; /usr/local/bin/backup.sh && ${CURL} ${URL} || ${CURL} ${URL}/fail`,
        },
        {
          p: 'With a systemd timer, add the calls to the service it starts. `Type=oneshot` makes systemd wait for the job before the call:',
        },
        {
          code: `[Service]\nType=oneshot\nExecStartPre=-/usr/bin/${CURL} ${URL}/start\nExecStart=/usr/local/bin/backup.sh\nExecStartPost=/usr/bin/${CURL} ${URL}`,
        },
        {
          p: 'In GitHub Actions, save the address as a repository secret named `SECFLASH_HEARTBEAT_URL`, then add these steps at the end of the job:',
        },
        {
          code: `- name: Ping SecFlash\n  if: success()\n  run: ${CURL} "\${{ secrets.SECFLASH_HEARTBEAT_URL }}"\n- name: Tell SecFlash it failed\n  if: failure()\n  run: ${CURL} "\${{ secrets.SECFLASH_HEARTBEAT_URL }}/fail"`,
        },
      ],
    },
  ],
}
