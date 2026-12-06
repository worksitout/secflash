// Docs page "Set up a channel": connecting Telegram, Slack, Discord, Email, Webhook, PagerDuty,
// ntfy or Microsoft Teams from the Integrations pop-up, and the rule that decides what each gets.
// Steps follow lib/integrations.ts and lib/emailProviders.ts; the rule follows
// pages/settings/ChannelRuleDialog and api/app/services/channel_rules.py.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const ALERT_CHANNELS_PAGE: DocPage = {
  id: 'alert-channels',
  label: 'Set up a channel',
  summary: 'Send alerts to Telegram, Slack, Discord, email, a webhook, PagerDuty, ntfy or Teams.',
  keywords:
    'channel integrations telegram bot token chat id slack discord webhook email smtp gmail outlook icloud zoho fastmail brevo resend postmark mailgun ses pagerduty ntfy teams test edit rule quiet hours rate limit severity apps kinds daily limit',
  blocks: [
    {
      id: 'connect',
      title: 'Connect a channel',
      level: 2,
      body: [
        {
          p: 'A channel is a place outside the dashboard that alerts are sent to, such as Telegram or email. An admin sets it up.',
        },
        {
          steps: [
            'Open the menu under your name at the bottom of the sidebar and choose **Integrations**. The **Integrations** button on the Alerts page opens the same pop-up.',
            'Choose **Alert channels** on the left. Slack, Discord and Microsoft Teams are under **Alerts to team chat**, PagerDuty under **On-call paging**, and Email, ntfy, Telegram and Webhook under **Alerts by email, push and webhook**.',
            'Open the card of the channel. Its steps are on the left under **Where to get it**, its fields on the right under **Connect**. Follow the steps for that channel below, then press **Save**.',
            'Press **Test**. A test alert goes to that one channel, and the card says "Sent. Check that it arrived." when it went out.',
          ],
        },
        {
          shot: {
            id: 'integrations-alert-channels',
            alt: 'The Integrations pop-up on Alert channels: cards for Slack, Discord, Microsoft Teams, PagerDuty, Email, ntfy, Telegram and Webhook, each marked Connected or Not connected.',
          },
        },
      ],
    },
    {
      id: 'telegram',
      title: 'Telegram',
      level: 3,
      fold: true,
      steps: [
        'In Telegram, open BotFather (`https://t.me/BotFather`), send `/newbot` and pick a name. BotFather answers with a token that looks like `123456789:AAH...`.',
        'Open a chat with your new bot and send it any message, such as hi.',
        'Open `https://api.telegram.org/bot<token>/getUpdates` in a browser, with your token in place of `<token>`. Find `"chat":{"id":123456789` in the answer. That number is your chat ID.',
        'Paste the token into **Bot token** and the number into **Chat ID**, press **Save**, then **Test**.',
      ],
    },
    {
      id: 'slack',
      title: 'Slack',
      level: 3,
      fold: true,
      body: [
        {
          steps: [
            'Create a Slack app at `https://api.slack.com/apps`, with **From scratch**, in your workspace.',
            'In the app’s settings open **Incoming Webhooks** and turn it on.',
            'Click **Add New Webhook to Workspace**, pick the channel, then copy the Webhook URL.',
            'Paste it into the card, press **Save**, then **Test**.',
          ],
        },
        { p: 'One webhook posts to one Slack channel.' },
      ],
    },
    {
      id: 'discord',
      title: 'Discord',
      level: 3,
      fold: true,
      steps: [
        'In Discord, open **Edit Channel**, **Integrations**, **Webhooks**, **New Webhook**.',
        'Press **Copy Webhook URL**, paste it into the card, press **Save**, then **Test**.',
      ],
    },
    {
      id: 'email',
      title: 'Email',
      level: 3,
      fold: true,
      body: [
        {
          steps: [
            'Pick your mail provider under **Provider**: Gmail, Outlook / Microsoft 365, iCloud Mail, Zoho Mail, Fastmail, Brevo, Resend, Postmark, Mailgun, Amazon SES or Custom SMTP. **Host**, **Port** and **Security** fill in, and the left side shows that provider’s steps for getting a password.',
            'Fill in **User**, **From address** (an address the provider lets you send from) and **Send alerts to**.',
            'Press **Save**, then save the password in the field below it. The password is stored encrypted and is never shown again.',
            'Press **Test**.',
          ],
        },
        {
          p: 'Note: for Gmail the password is an app password, which needs 2-Step Verification on the Google account.',
        },
        {
          p: 'Note: for Outlook, use a Microsoft 365 work mailbox. Its admin first turns on Authenticated SMTP for it.',
        },
        {
          p: 'Note: Zoho Mail, Mailgun and Amazon SES also ask for your account type or region, which sets the host.',
        },
        {
          p: 'Note: set **Security** to **None** only for a mail server on the same machine or on your private network. Without encryption the password and the alerts travel as plain text.',
        },
      ],
    },
    {
      id: 'webhook',
      title: 'Webhook',
      level: 3,
      fold: true,
      body: [
        {
          p: 'A [[webhook]] sends each alert to an address of your choice. Paste any address that accepts a JSON POST, for example the Production URL of a Webhook node in n8n with its method set to POST. Press **Save**, then **Test**. Each alert arrives with these fields:',
        },
        { code: 'id, kind, title, message, severity, app_id, finding_id, at, text, repeat' },
        { p: '[Webhook format](/docs/webhook-format) describes each field.' },
      ],
    },
    {
      id: 'pagerduty',
      title: 'PagerDuty',
      level: 3,
      fold: true,
      body: [
        {
          steps: [
            'In PagerDuty, open a service, then **Integrations**, **Add an integration**, **Events API V2**.',
            'Copy the Integration Key, paste it into **Integration key**, press **Save**, then **Test**.',
          ],
        },
        {
          p: 'PagerDuty opens an incident for critical alerts and for App down and Server down. The incident is resolved when the site or server comes back, or when every issue the alert was about is fixed, ignored or marked as expected.',
        },
      ],
    },
    {
      id: 'ntfy',
      title: 'ntfy',
      level: 3,
      fold: true,
      steps: [
        'Install the ntfy app on your phone from `https://ntfy.sh`.',
        'Tap +, and subscribe to a topic with a long random name, for example `secflash-k29fj3ma8x`. Anyone who knows the name can read the topic, so treat it like a password.',
        'Paste `https://ntfy.sh/<topic>` into the card, press **Save**, then **Test**.',
      ],
    },
    {
      id: 'teams',
      title: 'Microsoft Teams',
      level: 3,
      fold: true,
      body: [
        {
          steps: [
            'In the Teams channel, open **Workflows** and add the template that posts when a Teams webhook request is received.',
            'Copy the address it gives you, paste it into the card, press **Save**, then **Test**.',
          ],
        },
        {
          p: 'Note: the workflow belongs to the person who made it. Add a co-owner, so alerts keep arriving if that person leaves.',
        },
      ],
    },
    {
      id: 'channel-rules',
      title: 'What each channel gets',
      level: 2,
      body: [
        {
          p: 'A new channel gets every alert at once. To change that, open **Settings**, **Notifications** and press **Edit rule** on the channel’s row under **Where alerts go**. **Save rule** keeps your changes, and **Reset to default** puts back the rule a new channel has.',
        },
        {
          table: {
            head: ['Setting', 'What it does'],
            rows: [
              [
                '**Apps**',
                'All apps, or the apps you pick. Alerts that are about no app, such as a server issue, always pass.',
              ],
              ['**Alert kinds**', 'Every kind that is on, or the kinds you pick.'],
              [
                '**Lowest severity sent**',
                '**Any severity**, **Medium and up** or **Critical only**. Alerts with no severity, such as Score dropped, always pass.',
              ],
              [
                '**Quiet hours**',
                'A start and an end time, in the server’s time zone or one you pick. Alerts in that time are held and sent as one message when it ends.',
              ],
              [
                '**Rate limit**',
                'At most 1 message per the number of minutes you set, from 0 (no limit) to 1440. Alerts held by it are sent as one message when the time is up.',
              ],
            ],
          },
        },
        {
          p: 'Each channel also sends at most 10 alerts of one kind a day. The rest of that kind go out as one summary when the day ends.',
        },
        {
          p: 'App down, Server down, a critical detection and a critical sign of a hijacked site are sent at once, whatever the quiet hours, rate limit and daily limit say.',
        },
        {
          p: 'The same card has **Test** on each row and **Send test alert to all**. A test always goes out at once. Every alert stays listed on the Alerts page, whatever the rules say.',
        },
      ],
    },
  ],
}
