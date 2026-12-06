// The services SecFlash connects to, for the Integrations pop-up: name, logo (Simple Icons, where
// the company has one), its category, a one-line tagline for the card, what it's for, where to get
// the key (steps with links), the settings it fills (a secret key, plus plain `fields` where it needs
// more, like Jira's site) and how to test it; services that share one key (Google's two) list each
// one. The pop-up's category list (CATEGORIES) puts the three kinds of alert channel in one entry,
// Alert channels. Adding a service here adds its card. The hosting accounts are in lib/integrationsCloud,
// GitHub Issues and the other repo hosts in lib/integrationsRepos.
// Uses: lib/logos (logoFor), lib/integrationTypes, lib/integrationsCloud, lib/integrationsRepos,
// lib/integrationsChatTrackers (Matrix, Google Chat, Plane, Asana).
// Used by: pages/integrations (the pop-up and its parts), tests.
import { logoFor } from './logos'
import { CHAT_TRACKER_INTEGRATIONS } from './integrationsChatTrackers'
import { CLOUD_INTEGRATIONS } from './integrationsCloud'
import { REPO_INTEGRATIONS } from './integrationsRepos'
import type { Integration } from './integrationTypes'

/** The categories: `label` in the pop-up's category list, `title` above its cards. A title
 *  says what the cards are for by itself; there is no line under it. */
export const GROUPS: { id: Integration['group']; label: string; title: string }[] = [
  { id: 'speed', label: 'Speed', title: 'Speed tests' },
  {
    id: 'code',
    label: 'Code',
    title: 'Code scanning',
  },
  {
    id: 'tracking',
    label: 'Work tracking',
    title: 'Issue trackers',
  },
  {
    id: 'chat',
    label: 'Team chat',
    title: 'Alerts to team chat',
  },
  {
    id: 'paging',
    label: 'Paging',
    title: 'On-call paging',
  },
  {
    id: 'alerts',
    label: 'Direct alerts',
    title: 'Alerts by email, push and webhook',
  },
  {
    id: 'cloud',
    label: 'Hosting and cloud',
    title: 'Hosting account checks',
  },
  {
    id: 'server',
    label: 'Server',
    title: 'Server-down alerts',
  },
]

/** The pop-up's category list: one entry per group, except the three kinds of alert channel
 *  (team chat, paging, direct), which are one entry. `?integrations=<category id>` opens the
 *  pop-up on it. */
export const CHANNELS_CATEGORY = 'channels'
export const CATEGORIES: { id: string; label: string; groups: Integration['group'][] }[] = [
  { id: 'speed', label: 'Speed', groups: ['speed'] },
  { id: 'code', label: 'Code', groups: ['code'] },
  { id: 'tracking', label: 'Work tracking', groups: ['tracking'] },
  { id: CHANNELS_CATEGORY, label: 'Alert channels', groups: ['chat', 'paging', 'alerts'] },
  { id: 'cloud', label: 'Hosting and cloud', groups: ['cloud'] },
  { id: 'server', label: 'Server', groups: ['server'] },
]

/** The category a `?integrations=` value names, or null (a card, or the grid). */
export const categoryOf = (value: string | null | undefined): string | null =>
  CATEGORIES.some((c) => c.id === value) ? (value as string) : null

export const INTEGRATIONS: Integration[] = [
  {
    id: 'google',
    name: 'Google',
    logo: logoFor('google'),
    group: 'speed',
    tagline: 'Speed tests and real-visitor speed data, with one key.',
    purpose: 'PageSpeed Insights (lab speed tests) and Chrome UX Report (real visitors). One key.',
    services: [
      {
        name: 'PageSpeed Insights',
        purpose:
          'Lab speed tests of your key pages: the score, Core Web Vitals and what to fix, on mobile and desktop.',
      },
      {
        name: 'Chrome UX Report',
        purpose:
          'Real visitors: how fast your pages load for people using Chrome, over the last 28 days.',
      },
    ],
    secretKey: 'google_api_key',
    keyLabel: 'API key',
    placeholder: 'AIza...',
    test: { kind: 'google' },
    keyLink: { label: 'Create the key', href: 'https://console.cloud.google.com/apis/credentials' },
    note: 'Free. No billing account needed.',
    steps: [
      { text: 'Open Google Cloud and sign in.', href: 'https://console.cloud.google.com' },
      {
        text: 'Click the project picker at the top, then New project. Name it secflash, click Create, and make sure it is selected.',
      },
      {
        text: 'Turn on the PageSpeed Insights API: click Enable.',
        href: 'https://console.cloud.google.com/apis/library/pagespeedonline.googleapis.com',
      },
      {
        text: 'Turn on the Chrome UX Report API: click Enable.',
        href: 'https://console.cloud.google.com/apis/library/chromeuxreport.googleapis.com',
      },
      {
        text: 'Go to Credentials, click Create credentials, then API key. Copy the key.',
        href: 'https://console.cloud.google.com/apis/credentials',
      },
      {
        text: 'Click the new key. Under API restrictions choose Restrict key and tick both APIs. Under Application restrictions choose IP addresses and add your server’s IP. Save.',
      },
      { text: 'Paste the key on the right, Save, then Test.' },
    ],
  },
  {
    id: 'github',
    name: 'GitHub',
    logo: logoFor('github'),
    group: 'code',
    tagline: 'Read-only access to your repos, for the code scan.',
    purpose: 'Read-only access to the repos you pick, so each app can have its code checked.',
    secretKey: 'github_token',
    keyLabel: 'Token',
    placeholder: 'github_pat_...',
    test: { kind: 'github' },
    keyLink: {
      label: 'Create a token',
      href: 'https://github.com/settings/personal-access-tokens/new',
    },
    note: 'Read-only for code: SecFlash never writes to your code, and only reads the repos you pick. Optional: with Issues, Read and write it can open GitHub issues for findings, and with Commit statuses and Pull requests, Read and write it can report on pull requests (App settings, private repos only).',
    intro: 'Two parts: a token that reads your repos, then a repo linked to each app.',
    introMore:
      'One fine-grained token covers all the repos you pick (Contents: Read-only). Each app then gets its own repo linked, so the code scan knows which one to read: in the list below, in App settings → GitHub repo, or in the New report pop-up.',
    steps: [
      {
        text: 'Open GitHub’s page for a new fine-grained token (Settings → Developer settings → Personal access tokens → Fine-grained tokens).',
        href: 'https://github.com/settings/personal-access-tokens/new',
      },
      {
        text: 'Name it secflash and pick an expiration. 90 days is a good balance; you make a new one when it runs out.',
      },
      {
        text: 'Repository access: choose Only select repositories, and pick the repos of your apps.',
      },
      {
        text: 'Permissions → Repository permissions: set Contents to Read-only (Metadata turns on by itself).',
      },
      {
        text: 'Optional, only for the repo settings on the Cloud page (branch protection, Dependabot, secret scanning, code scanning): also set Administration and Code scanning alerts to Read-only. Without them the code scan works the same, and the Cloud page names the permission it lacks.',
      },
      {
        text: 'Optional, only for GitHub issues (App settings → GitHub issues): also set Issues to Read and write. Without it the code scan works the same; opening issues stops with a note that names this permission.',
      },
      {
        text: 'Optional, only for pull request reviews (App settings → Pull request reviews): also set Commit statuses and Pull requests to Read and write. Without them the review still runs and shows in SecFlash; the app’s settings say the token can’t write to pull requests.',
      },
      { text: 'Click Generate token and copy it. It starts with:', code: 'github_pat_' },
      { text: 'Paste it on the right, Save, then Test.' },
      {
        text: 'Link each app to its repo: below, in App settings → GitHub repo, or right in the New report pop-up. SecFlash suggests the repo whose name or website matches the app.',
      },
    ],
  },
  {
    id: 'github-webhook',
    name: 'Push webhook',
    logo: null,
    group: 'code',
    tagline: 'GitHub starts the code scan the moment you push.',
    purpose:
      'GitHub tells SecFlash about each push, so the code scan starts at once instead of at the next commit check (every 10 minutes by default). It needs SecFlash on a public address.',
    secretKey: 'github_webhook_secret',
    keyLabel: 'Secret',
    placeholder: 'A long random secret you make up',
    test: { kind: 'none' },
    steps: [
      { text: 'Make up a long random secret and save it on the right.' },
      {
        text: 'In the repo on GitHub: Settings, Webhooks, Add webhook, with this Payload URL:',
        code: 'https://<your SecFlash address>/api/hooks/github',
      },
      { text: 'Content type application/json, the same secret, and Just the push event.' },
      {
        text: 'For pull request reviews: choose Let me select individual events instead, and tick Pushes and Pull requests.',
      },
    ],
  },
  {
    id: 'email',
    name: 'Email',
    logo: null,
    group: 'alerts',
    tagline: 'Alerts by email through your mail provider.',
    purpose:
      'Alerts by email through your mail provider (Gmail, Outlook, iCloud, Resend and more) or any SMTP server.',
    test: { kind: 'alert', channel: 'email' },
    // The steps and key link follow the provider picked in the pop-up (lib/emailProviders).
    steps: [],
  },
  {
    id: 'ntfy',
    name: 'ntfy',
    logo: logoFor('ntfy'),
    group: 'alerts',
    tagline: 'Free push notifications on your phone.',
    purpose: 'Free push notifications on your phone. The quickest to set up.',
    secretKey: 'ntfy_url',
    placeholder: 'https://ntfy.sh/secflash-...',
    test: { kind: 'alert', channel: 'ntfy' },
    keyLink: { label: 'Get the ntfy app', href: 'https://ntfy.sh' },
    steps: [
      { text: 'Install the ntfy app on your phone (Android or iPhone).', href: 'https://ntfy.sh' },
      {
        text: 'Tap +, and subscribe to a topic with a long random name. Anyone who knows the name can read it, so treat it like a password. For example:',
        code: 'secflash-k29fj3ma8x',
      },
      {
        text: 'Paste the topic’s address on the right, Save, then Test:',
        code: 'https://ntfy.sh/<topic>',
      },
    ],
  },
  {
    id: 'telegram',
    name: 'Telegram',
    logo: logoFor('telegram'),
    group: 'alerts',
    tagline: 'Alerts as messages from your own bot.',
    purpose: 'Alerts as messages from your own Telegram bot.',
    secretKey: 'telegram_url',
    test: { kind: 'alert', channel: 'telegram' },
    keyLink: { label: 'Open BotFather', href: 'https://t.me/BotFather' },
    steps: [
      {
        text: 'In Telegram, open BotFather, send /newbot and pick a name. It gives you a token like 123456789:AAH...',
        href: 'https://t.me/BotFather',
      },
      { text: 'Open a chat with your new bot and send it any message, such as hi.' },
      {
        text: 'Open this address in your browser with your token in it, and find "chat":{"id":123456789. That number is your chat ID.',
        code: 'https://api.telegram.org/bot<token>/getUpdates',
      },
      { text: 'Paste the token and the chat ID on the right, Save, then Test.' },
    ],
  },
  {
    id: 'webhook',
    name: 'Webhook',
    logo: null,
    group: 'alerts',
    tagline: 'Each alert as JSON to any address.',
    purpose: 'Each alert sent as JSON to any address, for example an n8n workflow.',
    secretKey: 'webhook_url',
    placeholder: 'https://...',
    test: { kind: 'alert', channel: 'webhook' },
    steps: [
      {
        text: 'In n8n: add a Webhook node, set the method to POST, copy its Production URL and activate the workflow. Any service that takes a JSON POST works too.',
      },
      {
        text: 'Each alert arrives as JSON with these fields (repeat when it applies):',
        code: 'id, kind, title, message, severity, app_id, finding_id, at, text, repeat',
      },
      { text: 'Paste the URL on the right, Save, then Test.' },
    ],
  },
  {
    id: 'slack',
    name: 'Slack',
    logo: null,
    group: 'chat',
    tagline: 'Alerts in a Slack channel.',
    purpose: 'Each alert as a message in the Slack channel you pick.',
    secretKey: 'slack_webhook_url',
    placeholder: 'https://hooks.slack.com/services/...',
    test: { kind: 'alert', channel: 'slack' },
    keyLink: { label: 'Create a Slack app', href: 'https://api.slack.com/apps' },
    steps: [
      {
        text: 'Create a Slack app (From scratch) in your workspace.',
        href: 'https://api.slack.com/apps',
      },
      { text: 'In the app’s settings open Incoming Webhooks and turn it on.' },
      { text: 'Click Add New Webhook to Workspace, pick the channel, then copy the Webhook URL.' },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'One webhook is one channel.',
  },
  {
    id: 'discord',
    name: 'Discord',
    logo: logoFor('discord'),
    group: 'chat',
    tagline: 'Alerts in a Discord channel.',
    purpose: 'Each alert as a message in a Discord channel. It can never ping @everyone.',
    secretKey: 'discord_webhook_url',
    placeholder: 'https://discord.com/api/webhooks/...',
    test: { kind: 'alert', channel: 'discord' },
    steps: [
      { text: 'In Discord: Edit Channel, Integrations, Webhooks, New Webhook.' },
      { text: 'Copy Webhook URL, paste it on the right, Save, then Test.' },
    ],
  },
  {
    id: 'teams',
    name: 'Microsoft Teams',
    logo: null,
    group: 'chat',
    tagline: 'Alerts in a Teams channel.',
    purpose: 'Each alert as a card in a Teams channel, through a Workflows webhook.',
    secretKey: 'teams_webhook_url',
    placeholder: 'https://...',
    test: { kind: 'alert', channel: 'teams' },
    steps: [
      {
        text: 'In the Teams channel: open Workflows and add the template that posts when a Teams webhook request is received.',
      },
      { text: 'Copy the address it gives you, paste it on the right, Save, then Test.' },
    ],
    note: 'The workflow belongs to the person who made it. Add a co-owner so alerts keep coming if they leave.',
  },
  {
    id: 'pagerduty',
    name: 'PagerDuty',
    logo: logoFor('pagerduty'),
    group: 'paging',
    tagline: 'Page someone when something critical happens.',
    purpose:
      'Opens an incident for critical alerts and when a site or server goes down. Resolves it when the site or server comes back, or when the issues the alert was about are fixed, ignored or marked as expected. Lesser alerts never page anyone.',
    secretKey: 'pagerduty_key',
    keyLabel: 'Integration key',
    placeholder: 'Integration key',
    test: { kind: 'alert', channel: 'pagerduty' },
    steps: [
      {
        text: 'In PagerDuty: open a service, then Integrations, Add an integration, Events API V2.',
      },
      { text: 'Copy the Integration Key, paste it on the right, Save, then Test.' },
    ],
  },
  {
    id: 'linear',
    name: 'Linear',
    logo: logoFor('linear'),
    group: 'tracking',
    tagline: 'An issue for each finding, closed once it’s fixed.',
    purpose:
      'Opens a Linear issue for new findings, moves it to done when fixed and back when it returns. Each app picks a tracker in App settings.',
    secretKey: 'linear_api_key',
    keyLabel: 'API key',
    placeholder: 'lin_api_...',
    fields: [
      {
        key: 'linear_team_id',
        label: 'Team',
        placeholder: 'ENG',
        help: 'The team’s key, the letters before an issue’s number. Its ID works too.',
      },
    ],
    test: { kind: 'linear' },
    keyLink: {
      label: 'Create a Linear key',
      href: 'https://linear.app/settings/account/security',
    },
    steps: [
      {
        text: 'In Linear: Settings, Security & access, Personal API keys, New API key.',
        href: 'https://linear.app/settings/account/security',
      },
      {
        text: 'Permissions: pick these. Create issues alone isn’t enough, as the sync also reads issues and moves them:',
        code: 'Read, Write',
      },
      { text: 'Team access: choose only the teams SecFlash should use.' },
      { text: 'Paste the key and the team on the right, Save both, then Test.' },
      { text: 'In each app: App settings → Issue tracker, pick Linear and turn it on.' },
    ],
    note: 'Issues stay inside your Linear workspace. Text never holds secret values or evidence.',
  },
  {
    id: 'jira',
    name: 'Jira',
    logo: logoFor('jira'),
    group: 'tracking',
    tagline: 'A Jira issue for each finding, moved to done once it’s fixed.',
    purpose:
      'Opens a Jira Cloud issue for new findings and moves it through your workflow when they are fixed, return or are ignored. Each app picks a tracker in App settings.',
    secretKey: 'jira_api_token',
    keyLabel: 'API token',
    placeholder: 'ATATT...',
    fields: [
      { key: 'jira_site', label: 'Site', placeholder: 'https://acme.atlassian.net' },
      {
        key: 'jira_email',
        label: 'Email',
        placeholder: 'you@acme.com',
        help: 'The account that made the token.',
      },
      { key: 'jira_project_key', label: 'Project key', placeholder: 'SEC' },
      {
        key: 'jira_issue_type',
        label: 'Issue type',
        placeholder: 'Task',
        help: 'Optional. Task unless you set another.',
        optional: true,
      },
    ],
    test: { kind: 'jira' },
    keyLink: {
      label: 'Create a Jira token',
      href: 'https://id.atlassian.com/manage-profile/security/api-tokens',
    },
    steps: [
      {
        text: 'Open your Atlassian API tokens and choose Create API token with scopes.',
        href: 'https://id.atlassian.com/manage-profile/security/api-tokens',
      },
      {
        text: 'Pick Jira as the app, then these two scopes:',
        code: 'read:jira-work, write:jira-work',
      },
      {
        text: 'Copy the token, and paste it on the right with your site, email and project key. Save both, then Test.',
      },
      { text: 'In each app: App settings → Issue tracker, pick Jira and turn it on.' },
    ],
    note: 'Read is needed too: the sync checks an issue’s status and the moves your workflow allows. SecFlash can’t tell who can see a Jira project, so use one only your team can open.',
  },
  ...CHAT_TRACKER_INTEGRATIONS,
  ...CLOUD_INTEGRATIONS,
  {
    id: 'heartbeat',
    name: 'Healthchecks.io',
    logo: null,
    group: 'server',
    tagline: 'Tells you when the whole server is down.',
    purpose: 'Emails you if the pings stop, so you know when the whole server is down.',
    secretKey: 'heartbeat_url',
    placeholder: 'https://hc-ping.com/...',
    test: { kind: 'heartbeat' },
    keyLink: { label: 'Open Healthchecks.io', href: 'https://healthchecks.io' },
    note: 'Free for up to 20 checks.',
    steps: [
      { text: 'Sign up at healthchecks.io.', href: 'https://healthchecks.io' },
      {
        text: 'Click Add Check. Name it secflash, set Period to 5 minutes and Grace to 10 minutes, and save.',
      },
      { text: 'Copy the check’s ping URL:', code: 'https://hc-ping.com/...' },
      {
        text: 'Paste it on the right, Save, then Test. Gatus pings it every 5 minutes from then on. To get the "down" message on your phone too, add Telegram or another channel under Integrations on healthchecks.io.',
      },
    ],
  },
  ...REPO_INTEGRATIONS,
]
