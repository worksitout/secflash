// Who and what the demo is about: Harbor Goods, a made-up small company. Its projects, three apps,
// one server and its people. Only .example domains and an address from 203.0.113.0/24, the range
// set aside for documentation, so nothing here points at anything real.
// Uses: api/types, demo/fixtures/time. Used by: every file in demo/fixtures.
import type { App, User } from '@/api/types'
import { daysAgo } from './time'

export const SHOP = 1
export const DOCS = 2
export const API = 3

export const DOMAIN = 'harborgoods.example'
export const SERVER_ID = 1
export const SERVER_HOST = '203.0.113.24'
export const SERVER_NAME = 'harbor-prod-1'
export const ADMIN_EMAIL = 'demo@harborgoods.example'
export const DEV_EMAIL = 'dev@harborgoods.example'

export const STOREFRONT = 1
export const CONTENT = 2

export const PROJECTS = [
  {
    id: STOREFRONT,
    name: 'Storefront',
    description: 'The shop and the API behind it.',
    color: 'blue' as const,
    pinned: false,
    created_at: daysAgo(160),
    app_count: 2,
  },
  {
    id: CONTENT,
    name: 'Content',
    description: 'Docs and guides.',
    color: 'green' as const,
    pinned: false,
    created_at: daysAgo(150),
    app_count: 1,
  },
]

export const projectName = (id: number) => PROJECTS.find((p) => p.id === id)?.name ?? ''

export const USERS: User[] = [
  { id: 1, email: ADMIN_EMAIL, is_admin: true, created_at: daysAgo(160) },
  { id: 2, email: DEV_EMAIL, is_admin: false, created_at: daysAgo(96) },
]

/** An app as the API sends it, before its open counts and last report are filled in. */
type AppBase = Omit<App, 'open_issues' | 'last_scan_at'>

const SHARED = {
  status: 'active',
  added_via: 'dashboard',
  parent_id: null,
  expires_at: null,
  created_by: 1,
  preview_patterns: [],
  preview_days: 7,
  allowed_ports: [443],
  dkim_selectors: ['harbor1'],
  schedule_hours: 168,
  uptime_minutes: null,
  drift_checks: true,
  graphql_url: null,
  custom_header_name: null,
  custom_header_set: false,
  load_max_users: 100,
  load_seconds: 60,
  scope_include: '',
  scope_exclude: '',
  repo_include: '',
  repo_exclude: 'node_modules\nvendor\ndist\nbuild\ntest\ntests\n__tests__\nfixtures\ntestdata',
  issue_tracker: 'github',
  github_issues: false,
  issues_repo: null,
  repo_host: 'github',
  github_issues_min_severity: 'critical',
  github_issues_paused: '',
  github_issues_last: null,
  pr_review: false,
  pr_review_fail_on: 'critical',
  pr_review_paused: '',
  pr_review_last: null,
  alerts_muted: false,
  alerts_muted_until: null,
  alerts_mute_down: false,
  alerts_mute_active: false,
  test_login_url: null,
  test_login_user: null,
  test_login_type: 'form',
  test_login_set: false,
} satisfies Partial<AppBase>

export const APP_BASES: AppBase[] = [
  {
    ...SHARED,
    id: SHOP,
    name: 'Harbor Shop',
    project_id: STOREFRONT,
    url: 'https://shop.harborgoods.example',
    host: 'shop.harborgoods.example',
    repo: 'harborgoods-example/shop',
    repo_branch: 'main',
    // The shop has everything ZAP's active scan can use: a test login and both API files.
    openapi_path: 'openapi.yaml',
    graphql_url: 'https://shop.harborgoods.example/graphql',
    test_login_url: 'https://shop.harborgoods.example/login',
    test_login_user: 'scanner.test@harborgoods.example',
    test_login_set: true,
    created_at: daysAgo(158),
    pages: [
      { id: 1, url: 'https://shop.harborgoods.example/', label: 'Home' },
      { id: 2, url: 'https://shop.harborgoods.example/products', label: 'Products' },
      { id: 3, url: 'https://shop.harborgoods.example/checkout', label: 'Checkout' },
    ],
  },
  {
    ...SHARED,
    id: DOCS,
    name: 'Harbor Docs',
    project_id: CONTENT,
    url: 'https://docs.harborgoods.example',
    host: 'docs.harborgoods.example',
    repo: null,
    repo_branch: null,
    openapi_path: null,
    created_at: daysAgo(149),
    pages: [
      { id: 4, url: 'https://docs.harborgoods.example/', label: 'Home' },
      { id: 5, url: 'https://docs.harborgoods.example/guides/returns', label: 'Returns guide' },
    ],
  },
  {
    ...SHARED,
    id: API,
    name: 'Harbor API',
    project_id: STOREFRONT,
    url: 'https://api.harborgoods.example',
    host: 'api.harborgoods.example',
    repo: 'harborgoods-example/api',
    repo_branch: 'main',
    openapi_path: '/openapi.json',
    created_at: daysAgo(147),
    pages: [{ id: 6, url: 'https://api.harborgoods.example/docs', label: 'API docs' }],
  },
]

/** The one archived app: the old blog, kept for its history. Only the Archived view lists it. */
export const ARCHIVED_APP: AppBase = {
  ...SHARED,
  status: 'archived',
  id: 4,
  name: 'Harbor Blog',
  project_id: CONTENT,
  url: 'https://blog.harborgoods.example',
  host: 'blog.harborgoods.example',
  repo: null,
  repo_branch: null,
  openapi_path: null,
  created_at: daysAgo(140),
  pages: [{ id: 7, url: 'https://blog.harborgoods.example/', label: 'Home' }],
}

export const appBase = (id: number) => APP_BASES.find((a) => a.id === id) ?? APP_BASES[0]
export const appName = (id: number) => appBase(id).name
export const appUrl = (id: number) => appBase(id).url
