// Docs page "Hosting accounts and GitHub settings": the token each hosting provider needs, what
// its daily check reads, Find your apps, and the GitHub settings of linked repos. Facts follow
// lib/integrationsCloud.ts, pages/cloud (ProviderDetail, FindApps, GithubRepos) and
// api/app/services/schedules.py.
// Uses: the DocPage type. Used by: ./index.
import type { DocPage } from '../types'

export const CLOUD_ACCOUNTS_PAGE: DocPage = {
  id: 'cloud-accounts',
  label: 'Hosting accounts and GitHub settings',
  summary: 'Connect a hosting account with a read token and see how it is set up.',
  keywords:
    'cloud hosting account token hetzner digitalocean cloudflare supabase vercel netlify render fly.io railway firebase coolify neon stripe tailscale read-only scopes permissions needs more permission find your apps github repo settings branch protection dependabot secret scanning code scanning run check',
  blocks: [
    {
      id: 'connect',
      title: 'Connect an account',
      level: 2,
      paras: [
        'With a [[token]] under **Integrations**, **Hosting and cloud**, SecFlash reads each hosting account once a day and lists what it finds on the **Cloud** page. It only reads. For members and tokens it keeps counts and ids, never a name or an email.',
        'Each card in Integrations has the steps to make its token and a **Test** button. **Run check** on the account’s card, under **Cloud**, **Hosting accounts**, reads it again at once.',
      ],
    },
    {
      id: 'tokens',
      title: 'Which token each provider needs',
      level: 2,
      body: [
        {
          table: {
            head: ['Provider', 'Token', 'What is read'],
            rows: [
              [
                'Hetzner Cloud',
                'API token with **Read** only. One token covers one project.',
                'Which servers have a firewall and what each lets in, backups, load balancers, delete protection, unused addresses.',
              ],
              [
                'DigitalOcean',
                'Custom Scopes token with only: `droplet:read, firewall:read, snapshot:read, database:read, load_balancer:read, kubernetes:read, cdn:read, reserved_ip:read, block_storage:read, app:read`',
                'Cloud Firewalls and what they let in, backups, database trusted sources, load balancers, Kubernetes settings, unused addresses and disks.',
              ],
              [
                'Cloudflare',
                'Custom API token. For the zones: `Zone Read, DNS Read, Zone Settings Read, Zone WAF Read, Bot Management Read`. For the account: `Workers R2 Storage Read, Account Settings Read, Account API Tokens Read, Cloudflare Pages Read`.',
                'Zone settings, DNS records, WAF and rate limiting rules, bot settings, DNSSEC, public R2 buckets, members without 2FA, old API tokens.',
              ],
              [
                'Supabase',
                'Access token. If your account offers scoped tokens, start from No access and give read on: Advisors, Backups, Storage, Network Restrictions, SSL Enforcement, Auth Config, Organization Members. Leave the Read-only preset alone: Supabase says it includes secrets such as API keys.',
                'Supabase’s Security Advisor per project (tables without row-level security, for example), backups, public buckets, who can reach the database, login settings, members without MFA. Never your data.',
              ],
              [
                'Vercel',
                'Access token, limited to one team if you can.',
                'Each project’s protection settings and firewall switch, domains, the team’s default protection, whether Vercel marked one of your tokens as leaked. Never environment variables.',
              ],
              [
                'Netlify',
                'Personal access token with an expiry date.',
                'Sites and their domains, and whether a site on its own domain sends plain HTTP on to HTTPS.',
              ],
              [
                'Render',
                'API key.',
                'The access list of each Postgres database and Key Value instance. One that lets every address connect is reported.',
              ],
              [
                'Fly.io',
                'Read-only org token: `fly tokens create readonly -o personal -x 2160h`. Copy the whole line it prints, starting with `FlyV1`.',
                'Each app’s public ports. An app that serves plain HTTP without a redirect is reported.',
              ],
              [
                'Railway',
                'Account or workspace token, made under Account settings, Tokens.',
                'Projects and services. A database whose port is published through a TCP proxy is reported.',
              ],
              [
                'Firebase',
                'The JSON key file of a service account with only the roles **Firebase Rules Viewer** and **Firebase Authentication Viewer**. Make a new service account for it: the Firebase Admin SDK key can change everything.',
                'Firestore and Storage rules, read as text. A rule that lets anyone read or write everything is reported. Also anonymous sign-in and email enumeration protection.',
              ],
              [
                'Coolify',
                'API token with only `read`. On your own Coolify, turn on API access and save its address on the card.',
                'Public or unbacked-up databases, apps without HTTPS or with variables as build arguments, the Coolify version.',
              ],
              [
                'Neon',
                'Organization API key, under the organization’s Settings, API keys.',
                'IP Allow, the history window, logical replication, protected branches, required two-factor.',
              ],
              [
                'Stripe',
                'Restricted key with only **Webhook Endpoints: Read**, never the secret key.',
                'Webhooks that get every event or use plain HTTP, and test webhooks aimed at your apps.',
              ],
              [
                'Tailscale',
                'OAuth client with Read scopes only (listed on the card), or an API access token.',
                'Device keys that never expire or have expired, old devices, an allow-all policy, reusable auth keys.',
              ],
            ],
          },
        },
        {
          p: 'A token with fewer permissions than listed still works. The Cloud page then shows a **Needs more permission** line with the permission to add.',
        },
        {
          p: 'Note: tokens from Vercel, Netlify and Railway, a Render API key and a Neon API key carry your full rights. SecFlash only reads with them. Keep these tokens short-lived and delete them at the provider when you stop using them.',
        },
      ],
    },
    {
      id: 'find-apps',
      title: 'Find your apps',
      level: 2,
      paras: [
        '**Find your apps**, under **Cloud**, **Hosting accounts**, lists the sites in a connected account that are not apps in SecFlash yet. Tick the ones to add. Adding starts no report.',
      ],
    },
    {
      id: 'github-settings',
      title: 'Your repo’s GitHub settings',
      level: 2,
      body: [
        {
          p: 'Once a day SecFlash asks GitHub how each linked [[repo]] is set up and shows the answer on the GitHub card under **Cloud**, **Hosting accounts**. The GitHub token needs two more permissions for this, both Read-only: **Administration** and **Code scanning alerts**.',
        },
        {
          table: {
            head: ['What is read', 'Reported when'],
            rows: [
              [
                'Branch protection',
                'The default branch has no rule against force pushes and deletion (a ruleset or a classic rule).',
              ],
              [
                'Dependabot alerts and security updates',
                'Off. Security updates are named once alerts are on.',
              ],
              [
                'Secret scanning and push protection',
                'Off. Push protection is named once secret scanning is on.',
              ],
              [
                'Code scanning',
                'Neither GitHub’s default setup nor results uploaded by your own workflow.',
              ],
            ],
          },
        },
        {
          p: 'A part that is off is an issue with its own code (SF-CLD-601 to 606). It can be marked as expected, and a new one sends the **New cloud issue** alert if that alert is on.',
        },
        {
          p: 'Both timers are under **Monitoring**, **Schedules**. See [Schedules](/docs/schedules).',
        },
        {
          p: 'Note: on a private repo, GitHub offers branch protection, secret scanning and code scanning on its paid plans. For a repo without them the card says **Not available on this repo** and raises no issue.',
        },
      ],
    },
  ],
}
