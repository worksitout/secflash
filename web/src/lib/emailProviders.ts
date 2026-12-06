// Mail providers for the Email card in the Integrations pop-up: picking one fills the SMTP host,
// port and security, and shows that provider's own short setup steps and where to get the password.
// Providers with regions (Zoho, Mailgun, Amazon SES) pick the host from a region list.
// Uses: lib/integrationTypes (Step). Used by: integrations/EmailFields, integrations/IntegrationDetail, tests.
//
// Hosts, ports and usernames checked against each provider's own docs (2026-10-17):
//   Gmail       https://knowledge.workspace.google.com/admin/gmail/send-email-from-a-printer-scanner-or-app
//               https://support.google.com/accounts/answer/185833 (app passwords need 2-Step Verification)
//   Microsoft   https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365
//               https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission
//               https://support.microsoft.com/en-us/office/pop-imap-and-smtp-settings-for-outlook-com-d088b986-291d-42b8-9564-9c414e2aa040
//               (Outlook.com needs OAuth2, so only Microsoft 365 mailboxes with SMTP AUTH work)
//   iCloud      https://support.apple.com/en-us/102525
//   Zoho        https://www.zoho.com/mail/help/zoho-smtp.html
//   Fastmail    https://www.fastmail.help/hc/en-us/articles/1500000278342-Server-names-and-ports
//               https://www.fastmail.help/hc/en-us/articles/360058752854 (app passwords)
//   Brevo       https://help.brevo.com/hc/en-us/articles/7924908994450 and
//               https://developers.brevo.com/docs/smtp-integration (an SMTP key, not an API key)
//   Resend      https://resend.com/docs/send-with-smtp
//   Postmark    https://postmarkapp.com/developer/user-guide/send-email-with-smtp
//   Mailgun     https://documentation.mailgun.com/docs/mailgun/user-manual/sending-messages/send-smtp
//               (EU host: https://documentation.mailgun.com/docs/mailgun/api-reference/api-overview)
//   Amazon SES  https://docs.aws.amazon.com/ses/latest/dg/smtp-connect.html and
//               https://docs.aws.amazon.com/general/latest/gr/ses.html
import type { Step } from './integrationTypes'

export type Security = 'starttls' | 'ssl' | 'none'

export const SECURITY_OPTIONS: { id: Security; label: string }[] = [
  { id: 'starttls', label: 'STARTTLS' },
  { id: 'ssl', label: 'SSL/TLS' },
  { id: 'none', label: 'None' },
]

/** What the server uses when no security was saved: port 465 is SSL/TLS, every other STARTTLS. */
export function securityFromPort(port: string): Security {
  return port.trim() === '465' ? 'ssl' : 'starttls'
}

export interface Region {
  id: string
  label: string
  host: string
}

export interface EmailProvider {
  id: string
  name: string
  host: string
  port: string
  security: Security
  /** Filled into User when picked (Resend's fixed "resend"); otherwise User is left as typed. */
  user?: string
  userHint: string
  passwordLabel: string
  regions?: Region[]
  keyLink?: { label: string; href: string }
  steps: Step[]
  /** A caveat shown under the steps. */
  note?: string
}

const SES_REGIONS = [
  ['us-east-1', 'US East (N. Virginia)'],
  ['us-east-2', 'US East (Ohio)'],
  ['us-west-2', 'US West (Oregon)'],
  ['ca-central-1', 'Canada (Central)'],
  ['eu-west-1', 'Europe (Ireland)'],
  ['eu-west-2', 'Europe (London)'],
  ['eu-central-1', 'Europe (Frankfurt)'],
  ['eu-north-1', 'Europe (Stockholm)'],
  ['ap-south-1', 'Asia Pacific (Mumbai)'],
  ['ap-southeast-1', 'Asia Pacific (Singapore)'],
  ['ap-southeast-2', 'Asia Pacific (Sydney)'],
  ['ap-northeast-1', 'Asia Pacific (Tokyo)'],
  ['sa-east-1', 'South America (São Paulo)'],
].map(([id, label]) => ({ id, label: `${label} · ${id}`, host: `email-smtp.${id}.amazonaws.com` }))

const LAST_STEP: Step = {
  text: 'Fill in From (an address the provider lets you send from) and Send alerts to. Save, then Test.',
}

export const EMAIL_PROVIDERS: EmailProvider[] = [
  {
    id: 'gmail',
    name: 'Gmail',
    host: 'smtp.gmail.com',
    port: '587',
    security: 'starttls',
    userHint: 'Your full Gmail or Google Workspace address',
    passwordLabel: 'App password',
    keyLink: { label: 'Create an app password', href: 'https://myaccount.google.com/apppasswords' },
    steps: [
      {
        text: 'Turn on 2-Step Verification for your Google account. App passwords need it.',
        href: 'https://myaccount.google.com/signinoptions/twosv',
      },
      {
        text: 'Create an app password named secflash and copy the 16 letters.',
        href: 'https://myaccount.google.com/apppasswords',
      },
      { text: 'User: your full Gmail address. Password: the app password, not your normal one.' },
      LAST_STEP,
    ],
  },
  {
    id: 'outlook',
    name: 'Outlook / Microsoft 365',
    host: 'smtp.office365.com',
    port: '587',
    security: 'starttls',
    userHint: 'The full address of the Microsoft 365 mailbox',
    passwordLabel: 'Mailbox password',
    keyLink: {
      label: 'Microsoft’s SMTP settings',
      href: 'https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365',
    },
    steps: [
      {
        text: 'This works for a Microsoft 365 work mailbox. Ask your admin to turn on Authenticated SMTP for it: Microsoft 365 admin center → Users → Active users → the user → Mail → Manage email apps.',
        href: 'https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/authenticated-client-smtp-submission',
      },
      { text: 'User: the mailbox’s full address. Password: its password.' },
      LAST_STEP,
    ],
    note: 'Microsoft is retiring password sign-in for SMTP. Personal Outlook.com and Hotmail accounts already need a sign-in SecFlash doesn’t have (OAuth), so they won’t work. If Test fails, pick another provider.',
  },
  {
    id: 'icloud',
    name: 'iCloud Mail',
    host: 'smtp.mail.me.com',
    port: '587',
    security: 'starttls',
    userHint: 'Your full iCloud Mail address, for example you@icloud.com',
    passwordLabel: 'App-specific password',
    keyLink: { label: 'Create an app-specific password', href: 'https://account.apple.com' },
    steps: [
      {
        text: 'Sign in to your Apple Account, open Sign-In and Security → App-Specific Passwords, and create one named secflash.',
        href: 'https://account.apple.com',
      },
      { text: 'User: your full iCloud Mail address (you@icloud.com, not just you).' },
      { text: 'Password: the app-specific password.' },
      LAST_STEP,
    ],
  },
  {
    id: 'zoho',
    name: 'Zoho Mail',
    host: 'smtp.zoho.com',
    port: '465',
    security: 'ssl',
    userHint: 'Your full Zoho Mail address',
    passwordLabel: 'Password or app-specific password',
    regions: [
      { id: 'com', label: 'Personal or free (zoho.com)', host: 'smtp.zoho.com' },
      { id: 'pro', label: 'Paid organization (zoho.com)', host: 'smtppro.zoho.com' },
      { id: 'eu', label: 'Personal or free (zoho.eu)', host: 'smtp.zoho.eu' },
      { id: 'pro-eu', label: 'Paid organization (zoho.eu)', host: 'smtppro.zoho.eu' },
    ],
    keyLink: {
      label: 'Zoho’s SMTP settings',
      href: 'https://www.zoho.com/mail/help/zoho-smtp.html',
    },
    steps: [
      {
        text: 'Pick the server on the right: paid organizations with their own domain use smtppro. Your account’s exact server is in Zoho Mail → Settings → Mail Accounts → Server Configuration.',
      },
      {
        text: 'With two-factor sign-in on, create an app-specific password in Zoho Accounts → Security → App Passwords.',
        href: 'https://accounts.zoho.com',
      },
      { text: 'User: your full Zoho address. Password: the app-specific password.' },
      LAST_STEP,
    ],
  },
  {
    id: 'fastmail',
    name: 'Fastmail',
    host: 'smtp.fastmail.com',
    port: '465',
    security: 'ssl',
    userHint: 'Your full Fastmail address',
    passwordLabel: 'App password',
    keyLink: {
      label: 'How to make an app password',
      href: 'https://www.fastmail.help/hc/en-us/articles/360058752854',
    },
    steps: [
      {
        text: 'In Fastmail on the web, open Settings → Privacy & Security → Connected apps & API tokens → Manage app passwords and access, then New app password. Your normal password doesn’t work here.',
        href: 'https://www.fastmail.help/hc/en-us/articles/360058752854',
      },
      { text: 'User: your full Fastmail address. Password: the app password.' },
      LAST_STEP,
    ],
    note: 'Fastmail’s Basic plan has no SMTP access, so it can’t send alerts.',
  },
  {
    id: 'brevo',
    name: 'Brevo',
    host: 'smtp-relay.brevo.com',
    port: '587',
    security: 'starttls',
    userHint: 'The SMTP login shown on Brevo’s SMTP tab',
    passwordLabel: 'SMTP key',
    keyLink: { label: 'Open SMTP & API', href: 'https://app.brevo.com/settings/keys/smtp' },
    steps: [
      {
        text: 'In Brevo, open SMTP & API → SMTP. Copy the Login shown there into User.',
        href: 'https://app.brevo.com/settings/keys/smtp',
      },
      {
        text: 'Generate a new SMTP key and paste it as the password. It is an SMTP key, not an API key: the API key doesn’t work over SMTP.',
      },
      { text: 'From must be a sender or domain you added in Brevo.' },
      LAST_STEP,
    ],
  },
  {
    id: 'resend',
    name: 'Resend',
    host: 'smtp.resend.com',
    port: '465',
    security: 'ssl',
    user: 'resend',
    userHint: 'Always: resend',
    passwordLabel: 'API key',
    keyLink: { label: 'Create an API key', href: 'https://resend.com/api-keys' },
    steps: [
      { text: 'In Resend, add and verify your domain first.', href: 'https://resend.com/domains' },
      {
        text: 'Create an API key with Sending access. It is the SMTP password.',
        href: 'https://resend.com/api-keys',
      },
      { text: 'User is the word resend:', code: 'resend' },
      LAST_STEP,
    ],
  },
  {
    id: 'postmark',
    name: 'Postmark',
    host: 'smtp.postmarkapp.com',
    port: '587',
    security: 'starttls',
    userHint: 'Your Server API token',
    passwordLabel: 'Server API token',
    keyLink: { label: 'Open your servers', href: 'https://account.postmarkapp.com/servers' },
    steps: [
      {
        text: 'In Postmark, open your server → API Tokens, and copy the Server API token.',
        href: 'https://account.postmarkapp.com/servers',
      },
      { text: 'Paste the same token as User and as the password.' },
      { text: 'From must be a confirmed sender signature or domain in Postmark.' },
      LAST_STEP,
    ],
  },
  {
    id: 'mailgun',
    name: 'Mailgun',
    host: 'smtp.mailgun.org',
    port: '587',
    security: 'starttls',
    userHint: 'The SMTP login, for example postmaster@mg.yourdomain.com',
    passwordLabel: 'SMTP password',
    regions: [
      { id: 'us', label: 'US', host: 'smtp.mailgun.org' },
      { id: 'eu', label: 'EU', host: 'smtp.eu.mailgun.org' },
    ],
    keyLink: { label: 'Open Mailgun domains', href: 'https://app.mailgun.com/mg/sending/domains' },
    steps: [
      {
        text: 'Pick the region your Mailgun domain was created in. Credentials only work in their own region.',
      },
      {
        text: 'Open Sending → Domain settings → SMTP credentials for your domain, and add or reset a login. Copy its password; Mailgun shows it once.',
        href: 'https://app.mailgun.com/mg/sending/domains',
      },
      { text: 'User: the SMTP login. Password: its SMTP password, not an API key.' },
      LAST_STEP,
    ],
  },
  {
    id: 'ses',
    name: 'Amazon SES',
    host: 'email-smtp.us-east-1.amazonaws.com',
    port: '587',
    security: 'starttls',
    userHint: 'The SMTP user name SES created (not an AWS access key)',
    passwordLabel: 'SMTP password',
    regions: SES_REGIONS,
    keyLink: {
      label: 'Open SES SMTP settings',
      href: 'https://console.aws.amazon.com/ses/home#/smtp',
    },
    steps: [
      { text: 'Pick the AWS region where your SES identity is verified.' },
      {
        text: 'In the SES console, open SMTP settings → Create SMTP credentials. Copy the SMTP user name and password; they are shown once.',
        href: 'https://console.aws.amazon.com/ses/home#/smtp',
      },
      {
        text: 'Use those SMTP credentials, not your AWS access keys. While SES is in its sandbox, Send alerts to must be a verified address too.',
      },
      LAST_STEP,
    ],
  },
  {
    id: 'custom',
    name: 'Custom SMTP',
    host: '',
    port: '587',
    security: 'starttls',
    userHint: 'Whatever your mail server expects, often the full address',
    passwordLabel: 'Password',
    steps: [
      { text: 'Find your mail server’s outgoing (SMTP) settings: host, port and security.' },
      {
        text: 'Port 587 usually means STARTTLS, 465 SSL/TLS. Use None only for a mail server on this machine or your private network: the password then travels unencrypted.',
      },
      LAST_STEP,
    ],
  },
]

/** Steps shown before a provider is picked. */
export const PICK_STEPS: Step[] = [
  {
    text: 'Pick your mail provider on the right. Its host, port and security fill in, and its own steps show here.',
  },
  { text: 'Not listed? Pick Custom SMTP: any mail server works.' },
]

export function providerById(id: string): EmailProvider | undefined {
  return EMAIL_PROVIDERS.find((p) => p.id === id)
}

/** The provider an existing setup uses: the one saved, else the one whose host matches. */
export function detectProvider(saved: string, host: string): string {
  if (saved && providerById(saved)) return saved
  const h = host.trim().toLowerCase()
  if (!h) return ''
  const match = EMAIL_PROVIDERS.find((p) => p.host === h || p.regions?.some((r) => r.host === h))
  return match?.id ?? 'custom'
}

/** The region whose host is this host, else the provider's first. */
export function regionFor(p: EmailProvider, host: string): Region | undefined {
  return p.regions?.find((r) => r.host === host.trim().toLowerCase()) ?? p.regions?.[0]
}
