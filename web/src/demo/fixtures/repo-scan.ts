// The Cloud page's "What your repos use" and "Not found in your repos": what the code scans found in Harbor Goods' two repos. Apps and
// providers line up with demo/fixtures (world, cloud), and the suggestions use the real words from
// core/repo_scan/gaps.py, which a test in tests/test_repo_scan.py compares.
// Uses: api/schema, demo/fixtures (time, world). Used by: demo/routes.
import type { components } from '@/api/schema'
import { ago } from './time'
import { API, APP_BASES, SHOP } from './world'

type RepoScan = components['schemas']['RepoScanOut']
type Service = RepoScan['uses'][number]
type Suggestion = RepoScan['could_add'][number]

const free = (name: string, url: string, note: string) => ({ name, url, note, free: true })
const paid = (name: string, url: string, note: string) => ({ name, url, note, free: false })

const ERROR_TRACKING: Suggestion = {
  id: 'error_tracking',
  title: "We didn't find error tracking in this repo.",
  why: 'Without it, you hear about a crash from a user, if at all.',
  options: [
    free('GlitchTip', 'https://glitchtip.com/', 'Open source, runs on your server'),
    free('Sentry', 'https://sentry.io/', 'Free plan for one person'),
    paid('Bugsnag', 'https://www.bugsnag.com/', 'Paid, with a free tier'),
  ],
}

const RATE_LIMITING: Suggestion = {
  id: 'rate_limiting',
  title: "We didn't find rate limiting in this repo.",
  why: "It keeps one client from guessing passwords or running up your bill. A limit set at your proxy or CDN won't show up here.",
  options: [
    free('express-rate-limit', 'https://express-rate-limit.mintlify.app/', 'Open source, for Node'),
    free('SlowAPI', 'https://slowapi.readthedocs.io/', 'Open source, for Python'),
    free(
      'Cloudflare rate limiting',
      'https://developers.cloudflare.com/waf/rate-limiting-rules/',
      'Free plan includes a basic rule',
    ),
    paid('Arcjet', 'https://arcjet.com/', 'Paid, with a free tier'),
  ],
}

const BACKUPS: Suggestion = {
  id: 'backups',
  title: "We didn't find backups in this repo.",
  why: 'Hosted databases often back up on their own, so check yours is on and try a restore.',
  options: [
    free('restic', 'https://restic.net/', 'Open source, encrypted'),
    free('pgBackRest', 'https://pgbackrest.org/', 'Open source, for PostgreSQL'),
    free('Litestream', 'https://litestream.io/', 'Open source, for SQLite'),
    paid(
      "Your host's backups",
      'https://docs.hetzner.com/cloud/servers/backups-snapshots/overview/',
      'Usually a small paid add-on, for example Hetzner',
    ),
  ],
}

const DEPENDENCY_UPDATES: Suggestion = {
  id: 'dependency_updates',
  title: "We didn't find automatic dependency updates in this repo.",
  why: 'New holes in your packages get fixed upstream. A bot opens the update for you.',
  options: [
    free('Dependabot', 'https://docs.github.com/code-security/dependabot', 'Free on GitHub'),
    free('Renovate', 'https://docs.renovatebot.com/', 'Open source'),
  ],
}

const CI_SECURITY: Suggestion = {
  id: 'ci_security',
  title: "We didn't find CI security checks in this repo.",
  why: 'Checks on each pull request catch a problem before it ships, not after the next scan.',
  options: [
    free(
      'OSV-Scanner',
      'https://google.github.io/osv-scanner/',
      'Open source, finds known holes in packages',
    ),
    free('Gitleaks', 'https://gitleaks.io/', 'Open source, finds committed keys'),
    free('Trivy', 'https://trivy.dev/', 'Open source, finds risky config'),
    free('CodeQL', 'https://codeql.github.com/', 'Free on public repos'),
    paid('Semgrep', 'https://semgrep.dev/', 'Open source engine, paid rules and cloud'),
  ],
}

const service = (
  id: string,
  name: string,
  category: string,
  seen_in: string[],
  integration: string | null = null,
  connected = false,
): Service => ({ id, name, category, integration, connected, seen_in })

const SHOP_USES: Service[] = [
  service('hetzner', 'Hetzner Cloud', 'Hosting', ['infra/main.tf'], 'hetzner', true),
  service('supabase', 'Supabase', 'Database', ['package.json', 'supabase/config.toml'], 'supabase'),
  service('stripe', 'Stripe', 'Payments', ['package.json', '.env.example']),
  service('resend', 'Resend', 'Email', ['.env.example']),
  service('posthog', 'PostHog', 'Analytics', ['package.json']),
  service('cloudflare', 'Cloudflare', 'CDN or WAF', ['infra/main.tf'], 'cloudflare', true),
]

const API_USES: Service[] = [
  service('postgres', 'PostgreSQL', 'Database', ['package.json', 'docker-compose.yml']),
  service('redis', 'Redis', 'Database', ['docker-compose.yml']),
  service('sentry', 'Sentry', 'Error tracking', ['package.json', '.env.example']),
]

const FOUND = [
  {
    app: SHOP,
    commit: '9f3c1e7a2b4d6e8f0a1c3e5d7b9f2a4c6e8d0b1f',
    uses: SHOP_USES,
    could_add: [ERROR_TRACKING, RATE_LIMITING, BACKUPS, DEPENDENCY_UPDATES],
  },
  {
    app: API,
    commit: '2d8e4b6f1a3c5e7d9b0f2a4c6e8d1b3f5a7c9e0d',
    uses: API_USES,
    could_add: [BACKUPS, CI_SECURITY],
  },
]

export function repoScans(q: URLSearchParams): RepoScan[] {
  const project = q.get('project_id')
  return APP_BASES.filter((a) => !project || String(a.project_id) === project).map((a) => {
    const base = {
      app_id: a.id,
      app_name: a.name,
      repo: a.repo ?? null,
      repo_host: a.repo_host,
    }
    const found = FOUND.find((f) => f.app === a.id)
    return found
      ? {
          ...base,
          state: 'scanned' as const,
          scanned_at: ago(47),
          commit: found.commit,
          uses: found.uses,
          could_add: found.could_add,
        }
      : {
          ...base,
          state: 'no_repo' as const,
          scanned_at: null,
          commit: null,
          uses: [],
          could_add: [],
        }
  })
}
