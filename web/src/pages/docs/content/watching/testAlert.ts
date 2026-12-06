// Docs page "Test alert, repeats and reminders": the test alert (by hand or every N days), a
// critical alert sent again when nobody opened it, and the reminder for a critical issue that stays
// open. Facts follow api/app/services (alert_tests, alert_followup, alert_confirm),
// pages/settings/FollowUpCards and pages/alerts (ReminderSwitch, TestAlertSwitch).
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const TEST_ALERT_PAGE: DocPage = {
  id: 'test-alert',
  label: 'Test alert, repeats and reminders',
  summary: 'How to check that alerts reach you, and what SecFlash does when nobody reacts.',
  keywords:
    'test alert send test alert every days timer failed delivery repeat sent again unopened nobody reacts second channel reminder still open days hours',
  blocks: [
    {
      id: 'overview',
      title: 'Three settings',
      level: 2,
      paras: [
        'A connected channel can still reach nobody, for example when a webhook was deleted on the other side. The test alert checks that, and two more settings cover an alert nobody reacts to. The test alert and the reminder for an issue that stays open are at the top of the Alerts page. The repeat of an unopened critical alert is under **Settings**, **Notifications**.',
      ],
    },
    {
      id: 'test-alert',
      title: 'Test alert',
      level: 2,
      body: [
        {
          p: '**Send test alert**, at the top of the Alerts page, sends one plain message titled "Test alert" to every connected channel: "If you can read this, alerts reach you." A note at the bottom of the screen then says what each channel did.',
        },
        {
          p: 'To send one on a timer, tick **Send a test alert every** at the top of **Alerts**, **What to alert on** and pick 7, 14, 30 or 90 days. It is off until an admin switches it on. Each change saves at once. The first one goes out 24 hours after the newest channel was saved, and a test sent by hand starts the wait again.',
        },
        {
          p: 'Each test is a row in the Alerts list, with what every channel did. When a channel could not deliver it, the line beside the switch says so, for example "The test alert on 25 Nov failed on Email." While the timer is on, the Alert delivery list on Home says the same.',
        },
        {
          p: 'Note: a test on the timer waits for a channel’s quiet hours to end, so it arrives when someone would see it. It passes the [[rate limit]], the daily limit and the channel’s app, kind and severity filters. A test sent by hand goes out at once.',
        },
        {
          p: 'Note: PagerDuty is left out, so a test never opens an incident there. Its own **Test** button in Integrations checks it.',
        },
      ],
    },
    {
      id: 'unopened',
      title: 'A critical alert nobody opened',
      level: 2,
      body: [
        {
          p: 'A critical alert that nobody looked at is sent again. The title starts with "Repeat:" and the message starts with how long ago it first went out, for example "Sent 4 hours ago and not opened."',
        },
        {
          p: 'An alert counts as looked at when someone opens it or marks it seen on the Alerts page or opens the page of its issue. Repeats also stop once every issue the alert is about is fixed, ignored, snoozed, marked as expected or assigned to someone.',
        },
        {
          p: 'The **When nobody reacts** card sets the wait under **Send a critical alert again if nobody opened it**: after 1, 4, 12 or 24 hours, or Off. The default is 4 hours. An alert is sent again 3 times at most, and each wait is twice the one before: with the default, after 4 hours, then 8 more, then 16 more. In the Alerts list the row then reads "sent again once, not opened".',
        },
        {
          p: 'A repeat goes to the channels the alert was first sent on. **Second channel for repeats** adds one more, for example a second person’s channel or PagerDuty.',
        },
        {
          p: 'Note: a repeat waits for quiet hours, unless the alert is one that goes through them. It passes the rate limit.',
        },
      ],
    },
    {
      id: 'still-open',
      title: 'An issue that stays open',
      level: 2,
      body: [
        {
          p: 'The reminder is off until an admin switches it on. At the top of the Alerts page, tick **Remind me about critical issues I haven’t fixed**. Beside it, pick every 3, 5, 7 or 14 days. It starts at 7 days. Each change saves at once.',
        },
        {
          p: 'While it is on, a critical issue that stays open and untouched gets a reminder alert: "Still open after 7 days:" and the issue’s title. Several issues of one app come as one alert that counts them.',
        },
        {
          p: 'The days count from the newest of these: the last message about the issue, a change of its status, a note on it, the last reminder. The reminder comes again after the same wait, 4 times at most.',
        },
        {
          p: 'Reminders stop when the issue is snoozed, ignored, marked as expected or marked fixed, or when the app is paused.',
        },
        {
          p: 'Note: a reminder is an ordinary alert, so quiet hours, the rate limit, a channel’s app filter and a muted app all apply to it.',
        },
      ],
    },
  ],
}
