// The Cloud page: the hosting accounts Harbor Goods connected and what they say about themselves,
// one address Cloudflare holds that isn't an app yet, and GitHub with its two repos' settings, with
// the real check ids and words from worker/jobs/cloud. Nothing here is a key.
// Uses: api/hooks-cloud, demo/fixtures (time, world). Used by: demo/routes.
import type { CloudProvider } from '@/api/hooks-cloud'
import { ago } from './time'
import { DOMAIN } from './world'

/** A Cloudflare Pages project the account holds that isn't an app here yet (Find your apps). */
const STATUS_HOST = `status.${DOMAIN}`

const unused = (provider: string, name: string): CloudProvider => ({
  provider,
  name,
  connected: false,
  status: null,
  error: '',
  checked_at: null,
  findings: [],
  expected: [],
})

export const CLOUD: CloudProvider[] = [
  {
    provider: 'hetzner',
    name: 'Hetzner Cloud',
    connected: true,
    status: 'done',
    error: '',
    checked_at: ago(5),
    findings: [
      {
        check_id: 'cloud.hetzner.open_port.harbor-fw.22',
        code: 'SF-CLD-102',
        severity: 'medium',
        title: 'Firewall harbor-fw lets anyone reach SSH (port 22)',
        location: 'hetzner:harbor-fw',
        summary: 'The rule is open to the whole internet: login attempts never stop.',
        fix: 'Limit port 22 to your own addresses in the Hetzner firewall.',
      },
      {
        check_id: 'cloud.hetzner.backups_off.harbor-web',
        code: 'SF-CLD-104',
        severity: 'medium',
        title: 'Server harbor-web has backups off',
        location: 'hetzner:harbor-web',
        summary:
          'If it’s deleted, breaks or gets locked by ransomware, there’s no copy to bring back.',
        fix: 'Turn on backups for it in the Hetzner console, on the server’s Backups tab.',
      },
      {
        check_id: 'cloud.hetzner.unused_firewall.old-staging',
        code: 'SF-CLD-103',
        severity: 'info',
        title: 'Firewall old-staging isn’t applied to any server',
        location: 'hetzner:old-staging',
        summary: 'It protects nothing.',
        fix: 'Apply it to a server or delete it.',
      },
    ],
    expected: [],
  },
  {
    provider: 'cloudflare',
    name: 'Cloudflare',
    connected: true,
    status: 'done',
    error: '',
    checked_at: ago(5),
    findings: [
      {
        check_id: `cloud.cloudflare.always_https.${DOMAIN}`,
        code: 'SF-CLD-302',
        severity: 'info',
        title: `${DOMAIN} doesn’t force HTTPS`,
        location: `cloudflare:${DOMAIN}`,
        summary: 'Visitors arriving over plain HTTP stay on it unless your app redirects them.',
        fix: 'Turn on Always Use HTTPS under SSL/TLS, Edge Certificates.',
      },
      {
        check_id: `cloud.cloudflare.no_rate_limit.${DOMAIN}`,
        code: 'SF-CLD-307',
        severity: 'info',
        title: `${DOMAIN} has no rate limiting rule`,
        location: `cloudflare:${DOMAIN}`,
        summary: 'Nothing at Cloudflare slows down someone hammering your login or API.',
        fix: 'Under Security, WAF, Rate limiting rules, add one for your login or API path. Every plan includes at least one rule.',
      },
      {
        check_id: `cloud.found.not_in_secflash.cloudflare.${STATUS_HOST}`,
        code: 'SF-CLD-701',
        severity: 'info',
        title: `${STATUS_HOST} isn’t an app in SecFlash`,
        location: 'cloudflare:harbor-status',
        summary:
          'It’s in this account, but nothing here checks it, so a problem on it would go unnoticed.',
        fix: 'Add it under Find your apps on the Cloud page, or mark it as expected if it doesn’t need checking.',
      },
    ],
    // The zone is the Shop already; the Pages project isn't an app yet.
    found: [
      { kind: 'app', name: DOMAIN, address: `https://${DOMAIN}`, added: true },
      { kind: 'app', name: 'harbor-status', address: `https://${STATUS_HOST}`, added: false },
    ],
    skipped: [{ check: 'Bot Fight Mode', needs: 'Bot Management: Read' }],
    expected: [
      {
        check_id: `cloud.cloudflare.min_tls.${DOMAIN}`,
        code: 'SF-CLD-303',
        severity: 'medium',
        title: `${DOMAIN} still allows TLS 1.0`,
        location: `cloudflare:${DOMAIN}`,
        summary: 'TLS 1.0 and 1.1 are retired and have known weaknesses.',
        fix: 'Set Minimum TLS Version to 1.2 under SSL/TLS, Edge Certificates.',
      },
    ],
  },
  unused('supabase', 'Supabase'),
  unused('vercel', 'Vercel'),
  unused('digitalocean', 'DigitalOcean'),
  unused('netlify', 'Netlify'),
  unused('render', 'Render'),
  unused('fly', 'Fly.io'),
  unused('railway', 'Railway'),
  unused('firebase', 'Firebase'),
  unused('coolify', 'Coolify'),
  unused('neon', 'Neon'),
  unused('stripe', 'Stripe'),
  unused('tailscale', 'Tailscale'),
  {
    provider: 'github',
    name: 'GitHub',
    hosting: false,
    connected: true,
    status: 'done',
    error: '',
    checked_at: ago(7),
    findings: [
      {
        check_id: 'cloud.github.branch_unprotected.harborgoods-example/shop',
        code: 'SF-CLD-601',
        severity: 'info',
        title: 'harborgoods-example/shop: the branch main isn’t protected',
        location: 'github:harborgoods-example/shop',
        summary:
          'Anyone who can push can rewrite its history or delete it, and a change can land without a pull request.',
        fix: 'In the repo’s Settings, Rules, Rulesets, add a ruleset for the default branch that blocks force pushes and deletion.',
      },
    ],
    expected: [],
    data: {
      repos: [
        {
          repo: 'harborgoods-example/api',
          private: true,
          branch: 'main',
          parts: {
            branch_protection: 'on',
            dependabot_alerts: 'on',
            dependabot_updates: 'on',
            secret_scanning: 'unavailable',
            push_protection: 'unavailable',
            code_scanning: 'unavailable',
          },
        },
        {
          repo: 'harborgoods-example/shop',
          private: false,
          branch: 'main',
          parts: {
            branch_protection: 'off',
            dependabot_alerts: 'on',
            dependabot_updates: 'on',
            secret_scanning: 'on',
            push_protection: 'on',
            code_scanning: 'on',
          },
        },
      ],
    },
  },
]
