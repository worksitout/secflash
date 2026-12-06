// Docs page "Will you hear about it?": the Alert delivery list on Home, one line each for the
// alert channel, the timed test alert, updates, backups, the restore test, unopened critical
// alerts and the site content watch. Facts follow api/app/services/alert_reach.py and pages/home/ReachBlock.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const ALERT_REACH_PAGE: DocPage = {
  id: 'alert-reach',
  label: 'Will you hear about it?',
  summary: 'The Alert delivery list on Home says whether a problem would reach a person.',
  keywords:
    'alert delivery home reach channel failed test alert automatic security updates backups restore test unopened critical site content watch needs attention waiting not set up get_alerts',
  blocks: [
    {
      id: 'list',
      title: 'Alert delivery on Home',
      level: 2,
      paras: [
        '**Alert delivery** is a list on Home. Each line answers one question: if this went wrong, would a person find out? A line has one of five marks: fine, needs attention, waiting, not set up or not known. Press **Open** or **Set up** at the end of a line to go to the place where it is fixed.',
        'When every line is fine the list shrinks to one sentence, "Alerts reach you, updates and backups are on." Press **Show** to open it again.',
      ],
    },
    {
      id: 'lines',
      title: 'The lines',
      level: 2,
      body: [
        {
          table: {
            head: ['Line', 'Fine when', 'Otherwise'],
            rows: [
              [
                '**Alert channel**',
                'At least one channel is connected and its last message went out.',
                '"No alert channel is connected", or the failing channel by name with the date the errors began, such as "Discord has failed since 14 Nov".',
              ],
              [
                '**Test alert**',
                'The last test went out on every channel, with its date, or the first one is still to come. Shown only while the test alert on a timer is on.',
                'Needs attention when the last test failed on a channel, named: "Last one failed on Email".',
              ],
              [
                '**Automatic security updates**',
                'They are on, with the time of the last run.',
                '"Off", or "On, but stopped: last ran" with the time.',
              ],
              [
                '**Backups**',
                'The last good backup is newer than the hours set for the backup alert.',
                '"No backup is set up" when none was ever recorded. Needs attention when the backup is older than the set hours or its record is gone.',
              ],
              [
                '**Restore test**',
                'Someone recorded a restore test. The line gives the date.',
                '"No restore test yet". The line shows once there are backups.',
              ],
              [
                '**Unopened critical alerts**',
                'None.',
                'The number of critical alerts nobody has opened while their issues are still open and unassigned.',
              ],
              [
                '**Site content watch**',
                'It is on and looked recently.',
                '"Off", or needs attention when it is on and has stopped looking.',
              ],
            ],
          },
        },
        {
          p: 'The three lines about updates, backups and the restore test cover the server SecFlash runs on. They appear once the Servers or Protections page has been opened.',
        },
        {
          p: 'A member sees the same lines. The links to Integrations and to **Settings**, **Notifications** show for admins, who can change those.',
        },
        {
          p: 'A coding agent reads the same list over [[MCP]] with `get_alerts`, in the settings part under `reach`.',
        },
      ],
    },
  ],
}
