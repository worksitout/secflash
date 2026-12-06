// More "Hosting and cloud" cards: Coolify, Neon, Stripe and Tailscale, each with what its check
// reads and the exact read permission its key needs (worker/jobs/cloud: coolify, neon, stripe,
// tailscale). Listed after the others in lib/integrationsCloud.
// Uses: lib/logos (logoFor), lib/integrationTypes. Used by: lib/integrationsCloud.
import { logoFor } from './logos'
import type { Integration } from './integrationTypes'

export const MORE_CLOUD_INTEGRATIONS: Integration[] = [
  {
    id: 'coolify',
    name: 'Coolify',
    logo: logoFor('coolify'),
    group: 'cloud',
    tagline: 'Public databases, backups, HTTPS and the Coolify version.',
    purpose:
      'Reads your apps, databases and servers: databases on a public port or without a backup schedule, apps without HTTPS or that pass variables to the build as build arguments, and whether Coolify is behind its newest release. It also lists your apps, so you can add them as apps. It never reads your variables or passwords.',
    secretKey: 'coolify_token',
    keyLabel: 'API token',
    placeholder: '1|...',
    fields: [
      {
        key: 'coolify_url',
        label: 'Address (self-hosted only)',
        placeholder: 'https://app.coolify.io',
        help: 'Empty: Coolify Cloud. Your own Coolify: its https address, reachable from the internet. Changing it removes the saved token.',
        optional: true,
      },
    ],
    test: { kind: 'cloud', provider: 'coolify' },
    keyLink: {
      label: 'Coolify API tokens',
      href: 'https://coolify.io/docs/core/security/credentials/api-tokens',
    },
    steps: [
      {
        text: 'Your own Coolify only: Settings, Advanced, set API access to Enabled. Coolify Cloud has it on.',
      },
      {
        text: 'In Coolify: Keys & Tokens, API Tokens, New token. Name it secflash and pick an expiry.',
      },
      { text: 'Under Permissions tick only:', code: 'read' },
      { text: 'Access: All resources in the team. Create the token and copy it.' },
      {
        text: 'Your own Coolify only: save its address on the right first. For Coolify Cloud leave it empty.',
      },
      { text: 'Paste the token on the right, Save, then Test.' },
    ],
    note: 'A read token can’t change anything, and Coolify hides every password and variable from it. Don’t tick read:sensitive or root. If your Coolify has an allowed-IPs list for the API, add this server’s address.',
  },
  {
    id: 'neon',
    name: 'Neon',
    logo: logoFor('neon'),
    group: 'cloud',
    tagline: 'IP Allow, restore history, protected branches and two-factor.',
    purpose:
      'Reads each project’s network and history settings, whether its default branch is protected and whether the organization requires two-factor. IP Allow and protected branches are only checked on plans that have them. It never reads connection strings or your data.',
    secretKey: 'neon_token',
    keyLabel: 'API key',
    placeholder: 'napi_...',
    test: { kind: 'cloud', provider: 'neon' },
    keyLink: {
      label: 'Neon API keys',
      href: 'https://neon.com/docs/manage/api-keys',
    },
    steps: [
      {
        text: 'In the Neon console, switch to your organization, then Settings, API keys.',
        href: 'https://console.neon.tech',
      },
      { text: 'Create new, pick Organization, name it secflash, and copy the key.' },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'Neon has no read-only API keys, so this key could change things. SecFlash only reads. Revoke it in Neon when you stop using it.',
  },
  {
    id: 'stripe',
    name: 'Stripe',
    logo: logoFor('stripe'),
    group: 'cloud',
    tagline: 'Webhooks that get every event or use plain HTTP.',
    purpose:
      'Reads your webhook endpoints and flags one that receives every event or is sent over plain HTTP. With a test-mode key it also flags a test webhook aimed at one of your apps. SecFlash never writes to Stripe.',
    secretKey: 'stripe_key',
    keyLabel: 'Restricted key',
    placeholder: 'rk_live_...',
    test: { kind: 'cloud', provider: 'stripe' },
    keyLink: { label: 'Open API keys', href: 'https://dashboard.stripe.com/apikeys' },
    steps: [
      {
        text: 'In Stripe: Developers, API keys, Create restricted key. Start with no permissions.',
        href: 'https://dashboard.stripe.com/apikeys',
      },
      {
        text: 'Name it secflash. Under Webhook, set only this one to Read:',
        code: 'Webhook Endpoints',
      },
      { text: 'Leave every other row on None, create the key and copy it.' },
      { text: 'Paste it on the right, Save, then Test.' },
    ],
    note: 'Only a restricted key (rk_live_ or rk_test_) is taken, never the secret key. A key reads only its own mode: a live key reads live webhooks, a test key test ones. Stripe’s API doesn’t show your team’s two-factor or Radar rules, so those aren’t read.',
  },
  {
    id: 'tailscale',
    name: 'Tailscale',
    logo: logoFor('tailscale'),
    group: 'cloud',
    tagline: 'Allow-all policies, old devices, keys that never expire.',
    purpose:
      'Reads your devices, access policy and auth keys: devices whose key never expires, has expired or that haven’t been seen for 60 days, a policy that lets every device reach every port, and reusable auth keys. Device owners’ email addresses are never kept.',
    secretKey: 'tailscale_token',
    keyLabel: 'Client secret or API token',
    placeholder: 'tskey-client-...',
    fields: [
      {
        key: 'tailscale_client_id',
        label: 'OAuth client ID',
        placeholder: 'k123...CNTRL',
        help: 'Only with an OAuth client secret. Leave empty for an API access token.',
        optional: true,
      },
    ],
    test: { kind: 'cloud', provider: 'tailscale' },
    keyLink: {
      label: 'Open trust credentials',
      href: 'https://login.tailscale.com/admin/settings/trust-credentials',
    },
    steps: [
      {
        text: 'In the Tailscale admin console: Settings, Trust credentials, Credential, OAuth.',
        href: 'https://login.tailscale.com/admin/settings/trust-credentials',
      },
      {
        text: 'Pick Read for these and nothing else:',
        code: 'devices:core:read, policy_file:read, auth_keys:read, feature_settings:read, networking_settings:read, dns:read',
      },
      { text: 'Generate credential and copy the client ID and the secret.' },
      { text: 'Paste the secret and the client ID on the right, Save, then Test.' },
    ],
    note: 'An OAuth client with only Read scopes can’t change anything. An API access token (tskey-api-) works too, but has your full rights and expires within 90 days. A client without some scopes still works. The Cloud page names what it couldn’t check.',
  },
]
