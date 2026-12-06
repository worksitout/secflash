// The Integrations cards of two team chats (Matrix, Google Chat) and two issue trackers (Plane,
// Asana): where to get the key, the settings each fills and how to test it. Spread into the list
// in lib/integrations; the pop-up groups cards by `group`.
// Uses: lib/logos (logoFor), lib/integrationTypes. Used by: lib/integrations, tests.
import { logoFor } from './logos'
import type { Integration } from './integrationTypes'

export const CHAT_TRACKER_INTEGRATIONS: Integration[] = [
  {
    id: 'matrix',
    name: 'Matrix',
    logo: logoFor('matrix'),
    group: 'chat',
    tagline: 'Alerts in a Matrix room, from your own bot account.',
    purpose:
      'Each alert as a message in one Matrix room, sent by a bot account you make. It can never ping @room or anyone named in it.',
    secretKey: 'matrix_access_token',
    keyLabel: 'Access token',
    placeholder: 'syt_...',
    fields: [
      {
        key: 'matrix_homeserver',
        label: 'Homeserver',
        placeholder: 'https://matrix-client.matrix.org',
        help: 'The client address of the bot’s server. For a matrix.org account it is the one shown here.',
      },
      {
        key: 'matrix_room_id',
        label: 'Room ID',
        placeholder: '!AbCdEf123:matrix.org',
        help: 'Room settings → Advanced → Internal room ID.',
      },
    ],
    test: { kind: 'alert', channel: 'matrix' },
    keyLink: { label: 'Open Element', href: 'https://app.element.io' },
    steps: [
      {
        text: 'Make a new Matrix account for the bot, for example secflash-bot, in Element or your own server’s app.',
        href: 'https://app.element.io',
      },
      { text: 'Invite the bot to the room, then accept the invite as the bot.' },
      {
        text: 'Signed in as the bot: Settings → Help & About → Advanced, and copy the Access token. Close the tab without signing out, or the token stops working.',
      },
      {
        text: 'In the room: Room settings → Advanced, and copy the Internal room ID. It starts with !',
      },
      {
        text: 'Paste the token on the right and Save. Then the homeserver and the room ID, Save, then Test.',
      },
    ],
    note: 'The token can do everything the bot account can, so use an account made only for this. SecFlash sends without end-to-end encryption; in an encrypted room its messages show as not encrypted.',
  },
  {
    id: 'googlechat',
    name: 'Google Chat',
    logo: logoFor('googlechat'),
    group: 'chat',
    tagline: 'Alerts in a Google Chat space.',
    purpose:
      'Each alert as a message in a Google Chat space, through its incoming webhook. It can never mention everyone.',
    secretKey: 'googlechat_webhook_url',
    keyLabel: 'Webhook URL',
    placeholder: 'https://chat.googleapis.com/v1/spaces/...',
    test: { kind: 'alert', channel: 'googlechat' },
    keyLink: { label: 'Open Google Chat', href: 'https://chat.google.com' },
    steps: [
      {
        text: 'Open Google Chat in a browser and go to the space.',
        href: 'https://chat.google.com',
      },
      {
        text: 'Click the space’s name at the top, then Apps & integrations, then Add webhooks.',
      },
      { text: 'Name it SecFlash and click Save.' },
      { text: 'Next to the new webhook, click More, then Copy link.' },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'Needs a Business or Enterprise Google Workspace account, with incoming webhooks allowed by your admin. One webhook is one space.',
  },
  {
    id: 'plane',
    name: 'Plane',
    logo: logoFor('plane'),
    group: 'tracking',
    tagline: 'A work item for each finding, moved to done once it’s fixed.',
    purpose:
      'Opens a Plane work item for new findings, moves it to done when fixed and back to the backlog when it returns. Plane Cloud or your own Plane. Each app picks a tracker in App settings.',
    secretKey: 'plane_api_key',
    keyLabel: 'API key',
    placeholder: 'plane_api_...',
    fields: [
      {
        key: 'plane_workspace',
        label: 'Workspace',
        placeholder: 'acme',
        help: 'The name in your Plane address: app.plane.so/acme.',
      },
      {
        key: 'plane_project',
        label: 'Project',
        placeholder: 'SEC',
        help: 'The project’s identifier, the letters before a work item’s number. Its ID works too.',
      },
      {
        key: 'plane_url',
        label: 'Address',
        placeholder: 'https://plane.example.com',
        help: 'Optional. Only for your own Plane; empty is Plane Cloud.',
        optional: true,
      },
    ],
    test: { kind: 'plane' },
    keyLink: { label: 'Open Plane', href: 'https://app.plane.so' },
    steps: [
      {
        text: 'Your own Plane only: type its address on the right and Save first. A new address forgets a saved key.',
      },
      {
        text: 'In Plane: Profile settings → Personal access tokens → Add personal access token. Name it secflash.',
        href: 'https://app.plane.so',
      },
      {
        text: 'The token works as your account, so that account must be a member of the project.',
      },
      { text: 'Paste the key, the workspace and the project on the right, Save both, then Test.' },
      { text: 'In each app: App settings → Issue tracker, pick Plane and turn it on.' },
    ],
    note: 'The sync reads work items and states, opens work items, moves them and comments. Text never holds secret values or evidence.',
  },
  {
    id: 'asana',
    name: 'Asana',
    logo: logoFor('asana'),
    group: 'tracking',
    tagline: 'A task for each finding, completed once it’s fixed.',
    purpose:
      'Opens an Asana task in one project for new findings, completes it when fixed or ignored, and marks it not done when it returns. Each app picks a tracker in App settings.',
    secretKey: 'asana_token',
    keyLabel: 'Personal access token',
    placeholder: '2/1200...',
    fields: [
      {
        key: 'asana_project_id',
        label: 'Project ID',
        placeholder: '1205000000000001',
        help: 'The long number after /project/ in the project’s address.',
      },
    ],
    test: { kind: 'asana' },
    keyLink: { label: 'Open the developer console', href: 'https://app.asana.com/0/my-apps' },
    steps: [
      {
        text: 'Open Asana’s developer console and click Create new token. Name it secflash.',
        href: 'https://app.asana.com/0/my-apps',
      },
      {
        text: 'Open the project in Asana and copy the long number after /project/ in its address.',
      },
      { text: 'Paste the token and the project ID on the right, Save both, then Test.' },
      { text: 'In each app: App settings → Issue tracker, pick Asana and turn it on.' },
    ],
    note: 'A personal access token can do everything its account can; Asana has no narrower token. Make it from an account that belongs only to the project’s team. Text never holds secret values or evidence.',
  },
]
