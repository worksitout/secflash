// The hosting accounts among the services SecFlash connects to (the "Hosting and cloud" cards):
// Hetzner Cloud, Cloudflare, Supabase, Vercel, DigitalOcean, Netlify, Render, Fly.io, Railway and
// Firebase, each with what its check reads and the exact read permissions its token needs. A new
// check that needs a permission names it here. Coolify, Neon, Stripe and Tailscale are in
// lib/integrationsCloudMore and come last.
// Uses: lib/logos (logoFor), lib/integrationTypes, lib/integrationsCloudMore.
// Used by: lib/integrations.
import { MORE_CLOUD_INTEGRATIONS } from './integrationsCloudMore'
import { logoFor } from './logos'
import type { Integration } from './integrationTypes'

const PARTLY =
  'A token without some of these still works. The Cloud page names what it couldn’t check.'

export const CLOUD_INTEGRATIONS: Integration[] = [
  {
    id: 'hetzner',
    name: 'Hetzner Cloud',
    logo: logoFor('hetzner'),
    group: 'cloud',
    tagline: 'Firewall rules, backups and what’s left exposed.',
    purpose:
      'Reads which servers have a firewall, what each one lets in, whether backups are on, load balancers, delete protection and unused addresses. Results are on the Cloud page.',
    secretKey: 'hetzner_token',
    keyLabel: 'Token',
    placeholder: 'Read token',
    test: { kind: 'cloud', provider: 'hetzner' },
    keyLink: { label: 'Open the Hetzner console', href: 'https://console.hetzner.cloud' },
    steps: [
      { text: 'In the Hetzner console: open your project, then Security, API tokens.' },
      { text: 'Generate a token with the Read permission only.' },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'A token works for one project. A Read token can’t change anything.',
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    logo: logoFor('cloudflare'),
    group: 'cloud',
    tagline: 'SSL settings, WAF, bots, public buckets and who can log in.',
    purpose:
      'Reads each zone’s settings, DNS records, WAF and rate limiting rules, bot settings and DNSSEC, public R2 buckets, members without 2FA and old API tokens. It also lists your zones and Pages projects, so you can add them as apps.',
    secretKey: 'cloudflare_token',
    keyLabel: 'Token',
    placeholder: 'API token',
    test: { kind: 'cloud', provider: 'cloudflare' },
    keyLink: {
      label: 'Create a Cloudflare token',
      href: 'https://dash.cloudflare.com/profile/api-tokens',
    },
    steps: [
      {
        text: 'Create a custom API token.',
        href: 'https://dash.cloudflare.com/profile/api-tokens',
      },
      {
        text: 'Give it these read permissions for the zones:',
        code: 'Zone Read, DNS Read, Zone Settings Read, Zone WAF Read, Bot Management Read',
      },
      {
        text: 'And these for the account:',
        code: 'Workers R2 Storage Read, Account Settings Read, Account API Tokens Read, Cloudflare Pages Read',
      },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: `${PARTLY} Members and API tokens are kept as ids and counts, never names or email addresses.`,
  },
  {
    id: 'supabase',
    name: 'Supabase',
    logo: logoFor('supabase'),
    group: 'cloud',
    tagline: 'Tables anyone can read, backups, public buckets and login settings.',
    purpose:
      'Reads Supabase’s Security Advisor for each project, such as tables without row level security, and its backups, public storage buckets, who can reach the database, login settings and members without MFA. It never reads your data.',
    secretKey: 'supabase_token',
    keyLabel: 'Token',
    placeholder: 'Access token',
    test: { kind: 'cloud', provider: 'supabase' },
    keyLink: {
      label: 'Create a Supabase token',
      href: 'https://supabase.com/dashboard/account/tokens',
    },
    steps: [
      { text: 'Create an access token.', href: 'https://supabase.com/dashboard/account/tokens' },
      {
        text: 'If your account offers scoped tokens, start from No access and give it read on:',
        code: 'Advisors, Backups, Storage, Network Restrictions, SSL Enforcement, Auth Config, Organization Members',
      },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: `Older tokens have full rights on your account, so prefer a scoped one. Don’t use the Read-only preset: Supabase says it includes secrets such as API keys. ${PARTLY} Members are kept as ids and counts, never names or email addresses.`,
  },
  {
    id: 'vercel',
    name: 'Vercel',
    logo: logoFor('vercel'),
    group: 'cloud',
    tagline: 'Public previews, the firewall, domains and leaked tokens.',
    purpose:
      'Reads each project’s protection settings and firewall switch, your domains, the team’s default protection and whether Vercel marked one of your tokens as leaked. SecFlash only reads, and never looks at environment variables.',
    secretKey: 'vercel_token',
    keyLabel: 'Token',
    placeholder: 'Access token',
    test: { kind: 'cloud', provider: 'vercel' },
    keyLink: { label: 'Create a Vercel token', href: 'https://vercel.com/account/tokens' },
    steps: [
      {
        text: 'Create a token, limited to one team if you can.',
        href: 'https://vercel.com/account/tokens',
      },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'Vercel has no read-only tokens, so this token could change things. SecFlash never does, but keep it short-lived.',
  },
  {
    id: 'digitalocean',
    name: 'DigitalOcean',
    logo: logoFor('digitalocean'),
    group: 'cloud',
    tagline: 'Firewall rules, backups, databases and what’s left exposed.',
    purpose:
      'Reads which Droplets have a Cloud Firewall, what each one lets in, whether backups are on, database trusted sources, load balancers, Kubernetes settings and unused addresses and disks. It also lists your App Platform apps, so you can add them as apps.',
    secretKey: 'digitalocean_token',
    keyLabel: 'Token',
    placeholder: 'Read-only token',
    test: { kind: 'cloud', provider: 'digitalocean' },
    keyLink: {
      label: 'Create a DigitalOcean token',
      href: 'https://cloud.digitalocean.com/account/api/tokens',
    },
    steps: [
      { text: 'Generate a new token.', href: 'https://cloud.digitalocean.com/account/api/tokens' },
      {
        text: 'Pick Custom Scopes and tick only these:',
        code: 'droplet:read, firewall:read, snapshot:read, database:read, load_balancer:read, kubernetes:read, cdn:read, reserved_ip:read, block_storage:read, app:read',
      },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: `A token with only read scopes can’t change anything. ${PARTLY}`,
  },
  {
    id: 'netlify',
    name: 'Netlify',
    logo: logoFor('netlify'),
    group: 'cloud',
    tagline: 'Sites on their own domain that don’t force HTTPS.',
    purpose:
      'Reads your sites and their domains, and whether each site on its own domain sends plain HTTP on to HTTPS. It also lists your sites, so you can add them as apps. SecFlash only reads, and never asks for environment variables.',
    secretKey: 'netlify_token',
    keyLabel: 'Token',
    placeholder: 'Personal access token',
    test: { kind: 'cloud', provider: 'netlify' },
    keyLink: {
      label: 'Create a Netlify token',
      href: 'https://app.netlify.com/user/applications#personal-access-tokens',
    },
    steps: [
      {
        text: 'In Netlify: User settings, Applications, Personal access tokens, New access token.',
        href: 'https://app.netlify.com/user/applications#personal-access-tokens',
      },
      { text: 'Name it secflash and pick an expiration date.' },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'Netlify has no read-only tokens, so this token could change things. SecFlash never does, but keep it short-lived.',
  },
  {
    id: 'render',
    name: 'Render',
    logo: logoFor('render'),
    group: 'cloud',
    tagline: 'Databases that accept connections from any address.',
    purpose:
      'Reads the access list of each Postgres database and Key Value instance, and flags one that lets every address connect. It also lists your web services and static sites, so you can add them as apps. SecFlash only reads, and never looks at environment variables.',
    secretKey: 'render_token',
    keyLabel: 'API key',
    placeholder: 'rnd_...',
    test: { kind: 'cloud', provider: 'render' },
    keyLink: {
      label: 'Create a Render API key',
      href: 'https://dashboard.render.com/u/settings?add-api-key',
    },
    steps: [
      {
        text: 'In Render: Account settings, API keys, Create API key.',
        href: 'https://dashboard.render.com/u/settings?add-api-key',
      },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: `A Render API key has your full rights in every workspace you belong to, so it could change things. SecFlash never does. Delete the key in Render when you stop using it.`,
  },
  {
    id: 'fly',
    name: 'Fly.io',
    logo: logoFor('fly.io'),
    group: 'cloud',
    tagline: 'Apps that answer plain HTTP without a redirect.',
    purpose:
      'Reads each app’s public ports and flags one that serves plain HTTP without sending it on to HTTPS. It also lists your apps’ hostnames and addresses, so you can add them as apps. It never reads secrets.',
    secretKey: 'fly_token',
    keyLabel: 'Token',
    placeholder: 'FlyV1 fm2_...',
    test: { kind: 'cloud', provider: 'fly' },
    keyLink: { label: 'Fly.io access tokens', href: 'https://fly.io/docs/security/tokens/' },
    steps: [
      {
        text: 'With flyctl, make a read-only token for your organization (personal, or its slug):',
        code: 'fly tokens create readonly -o personal -x 2160h',
      },
      { text: 'Copy the whole line it prints, starting with FlyV1.' },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: `A read-only token can’t change anything. It covers one organization and here runs out after 90 days (-x).`,
  },
  {
    id: 'railway',
    name: 'Railway',
    logo: logoFor('railway'),
    group: 'cloud',
    tagline: 'Databases reachable from the internet.',
    purpose:
      'Reads your projects and services and flags a database whose port is published through a TCP proxy. It also lists your services’ domains, so you can add them as apps. SecFlash only reads, and never asks for variables.',
    secretKey: 'railway_token',
    keyLabel: 'Token',
    placeholder: 'Account or workspace token',
    test: { kind: 'cloud', provider: 'railway' },
    keyLink: { label: 'Create a Railway token', href: 'https://railway.com/account/tokens' },
    steps: [
      {
        text: 'In Railway: Account settings, Tokens. Pick your workspace, name it secflash, Create.',
        href: 'https://railway.com/account/tokens',
      },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'Railway has no read-only tokens, so this token could change things. SecFlash never does. A token made in a project’s own settings doesn’t work here. Railway’s free plan allows 100 requests an hour; a check uses a handful.',
  },
  {
    id: 'firebase',
    name: 'Firebase',
    logo: logoFor('firebase'),
    group: 'cloud',
    tagline: 'Firestore and Storage rules that let anyone in.',
    purpose:
      'Reads your Firestore and Storage security rules as text and flags a rule that lets anyone read or write everything, including test-mode rules. It also reads whether anonymous sign-in and email enumeration protection are on. It never reads your data, and sends nothing to the database.',
    secretKey: 'firebase_key',
    keyLabel: 'Key file',
    placeholder: 'The whole JSON key file',
    test: { kind: 'cloud', provider: 'firebase' },
    keyLink: {
      label: 'Open service accounts',
      href: 'https://console.cloud.google.com/iam-admin/serviceaccounts',
    },
    steps: [
      {
        text: 'In the Google Cloud console, pick your Firebase project and create a service account named secflash.',
        href: 'https://console.cloud.google.com/iam-admin/serviceaccounts',
      },
      {
        text: 'Give it only these two roles:',
        code: 'Firebase Rules Viewer, Firebase Authentication Viewer',
      },
      { text: 'Open the account, Keys, Add key, Create new key, JSON. A file downloads.' },
      {
        text: 'Open the file, copy all of it, paste it on the right, Save, then Test.',
      },
    ],
    note: `Both roles can only view. Don’t use the Firebase Admin SDK key from Project settings: it can change everything. Realtime Database rules aren’t read. A key without the Authentication role still works. The Cloud page names what it couldn’t check.`,
  },
  ...MORE_CLOUD_INTEGRATIONS,
]
