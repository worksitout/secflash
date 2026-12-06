// Docs page "Matrix and Google Chat": connecting the two team chats added after the main channel
// page reached its size limit. Steps follow lib/integrationsChatTrackers.ts; the message rules
// follow worker/jobs/chat_channels.py.
// Uses: the DocPage type. Used by: ./index (Watching and alerts).
import type { DocPage } from '../types'

export const CHAT_CHANNELS_PAGE: DocPage = {
  id: 'matrix-google-chat',
  label: 'Matrix and Google Chat',
  summary: 'Send alerts to a Matrix room or a Google Chat space.',
  keywords:
    'channel integrations matrix element room bot access token homeserver google chat space webhook workspace team chat',
  blocks: [
    {
      id: 'about',
      title: 'Alerts in Matrix or Google Chat',
      level: 2,
      paras: [
        'Both are under **Alerts to team chat** in the Integrations pop-up, next to Slack, Discord and Microsoft Teams. They follow the same rules as every channel: see [Set up a channel](/docs/alert-channels). An alert can never ping everyone in the room or space, and text from a scanned site stays plain text.',
      ],
    },
    {
      id: 'matrix',
      title: 'Matrix',
      level: 2,
      body: [
        {
          steps: [
            'Make a new Matrix account for the bot, for example `secflash-bot`, in Element (`https://app.element.io`) or your own server’s app.',
            'Invite the bot to the room, then accept the invite as the bot.',
            'Signed in as the bot, in Element’s own settings, open **Help & About**, **Advanced**, and copy the **Access token**. Close the tab without signing out, or the token stops working.',
            'In the room, open **Room settings**, **Advanced**, and copy the **Internal room ID**. It starts with `!`.',
            'Paste the token into the Matrix card and press **Save**. Then type the **Homeserver** (for a matrix.org account: `https://matrix-client.matrix.org`) and the **Room ID**, press **Save**, then **Test**.',
          ],
        },
        {
          p: 'Alerts arrive as notices from the bot and never ping @room or anyone named in them. The token can do everything the bot account can, so use an account made only for this. Saving another homeserver forgets the token. SecFlash sends without end-to-end encryption, so in an encrypted room its messages show as not encrypted.',
        },
      ],
    },
    {
      id: 'google-chat',
      title: 'Google Chat',
      level: 2,
      body: [
        {
          steps: [
            'Open Google Chat in a browser and go to the space.',
            'Click the space’s name at the top, then **Apps & integrations**, then **Add webhooks**.',
            'Name it SecFlash and click **Save**.',
            'Next to the new webhook, click **More**, then **Copy link**.',
            'Paste it into the Google Chat card, press **Save**, then **Test**.',
          ],
        },
        {
          p: 'It needs a Business or Enterprise Google Workspace account, with incoming webhooks allowed by your admin. One webhook posts to one space.',
        },
      ],
    },
  ],
}
