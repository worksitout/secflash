// The demo's Routes and AI tabs and package health: Harbor API's routes in the code against what the
// scans reached and its openapi.json, Harbor Shop's AI SDKs, models, agent tools and MCP servers,
// and OpenSSF Scorecard scores for the shop's packages (the lookup is on in the demo).
// Uses: api/hooks-inventory-extras, api/hooks-inventory, demo/fixtures/world.
// Used by: demo/routes, demo/fixtures/inventory.
import type { PackageRow } from '@/api/hooks-inventory'
import type {
  AiInventory,
  PackageHealth,
  RouteCoverage,
  RouteRow,
} from '@/api/hooks-inventory-extras'
import { API, SHOP } from './world'

const AT = '2026-11-26T09:14:00Z'
const CODE_AT = '2026-11-26T08:40:00Z'

type Line = [string, string, string, string, number, string, string, 'listed' | 'missing' | 'only']

const route = ([method, path, params, file, line, state, reason, openapi]: Line): RouteRow => ({
  method,
  path,
  params: params
    ? params.split(' · ').map((p) => {
        const [where, names] = p.split(': ')
        return { where, names }
      })
    : [],
  file,
  line,
  state,
  reason,
  needs: '',
  openapi,
  in_code: file !== '',
})

const ROUTES: Line[] = [
  [
    'GET',
    '/v1/products',
    'query: q, category, page, limit',
    'src/routes/products.js',
    14,
    'reached',
    '',
    'listed',
  ],
  ['GET', '/v1/products/:id', 'path: id', 'src/routes/products.js', 41, 'reached', '', 'listed'],
  [
    'POST',
    '/v1/cart/items',
    'body: productId, quantity',
    'src/routes/cart.js',
    22,
    'reached',
    '',
    'listed',
  ],
  [
    'DELETE',
    '/v1/cart/items/:itemId',
    'path: itemId',
    'src/routes/cart.js',
    58,
    'not_reached',
    'Changes data',
    'listed',
  ],
  [
    'POST',
    '/v1/checkout',
    'body: cartId, shippingAddress, couponCode',
    'src/routes/checkout.js',
    19,
    'reached',
    '',
    'listed',
  ],
  [
    'POST',
    '/v1/coupons/validate',
    'body: code',
    'src/routes/coupons.js',
    12,
    'reached',
    '',
    'missing',
  ],
  [
    'GET',
    '/v1/orders/:orderId',
    'path: orderId',
    'src/routes/orders.js',
    33,
    'reached',
    '',
    'listed',
  ],
  [
    'POST',
    '/v1/orders/:orderId/refund',
    'path: orderId · body: reason, amount',
    'src/routes/orders.js',
    87,
    'not_reached',
    'Needs a login',
    'missing',
  ],
  [
    'GET',
    '/v1/customers/:id/export',
    'path: id · query: format',
    'src/routes/customers.js',
    112,
    'not_reached',
    'Not linked from anywhere',
    'missing',
  ],
  [
    'POST',
    '/v1/webhooks/stripe',
    'header: Stripe-Signature',
    'src/routes/webhooks.js',
    9,
    'reached',
    '',
    'listed',
  ],
  [
    'PUT',
    '/v1/admin/users/:id/role',
    'path: id · body: role',
    'src/routes/admin/users.js',
    48,
    'not_reached',
    'Needs a login',
    'missing',
  ],
  [
    'POST',
    '/internal/jobs/reindex',
    'body: index',
    'src/routes/internal.js',
    21,
    'not_reached',
    'Changes data',
    'missing',
  ],
  ['GET', '/health', '', 'src/server.js', 7, 'reached', '', 'listed'],
  ['GET', '/v2/products/search', 'query: q, sort', '', 0, 'answered_404', '', 'only'],
]

const API_ROUTES: RouteCoverage = {
  read: true,
  repo: 'harborgoods-example/api',
  commit: '4f2c91a',
  code_at: CODE_AT,
  routes: 13,
  reached: 8,
  not_reached: 5,
  params: 22,
  openapi: 'openapi.json',
  openapi_files: ['openapi.json'],
  not_in_openapi: 5,
  only_in_openapi: 1,
  parts: [
    { part: '/health', reached: 1, total: 1 },
    { part: '/internal', reached: 0, total: 1 },
    { part: '/v1/admin', reached: 0, total: 1 },
    { part: '/v1/cart', reached: 1, total: 2 },
    { part: '/v1/checkout', reached: 1, total: 1 },
    { part: '/v1/coupons', reached: 1, total: 1 },
    { part: '/v1/customers', reached: 0, total: 1 },
    { part: '/v1/orders', reached: 1, total: 2 },
    { part: '/v1/products', reached: 2, total: 2 },
    { part: '/v1/webhooks', reached: 1, total: 1 },
  ],
  parts_left_out: 0,
  reasons: [
    {
      key: 'login',
      count: 2,
      title: 'Need a login',
      line: '/v1/orders/:orderId/refund, /v1/admin/users/:id/role. The scan has no test login for this app.',
    },
    {
      key: 'changes',
      count: 2,
      title: 'Change data, so the look-only scan skipped them',
      line: 'POST and DELETE routes. An attack test with ZAP would send them.',
    },
    {
      key: 'not_linked',
      count: 1,
      title: 'Not linked from anywhere the scan looks',
      line: "/v1/customers/:id/export. Not in openapi.json and not called by the site's JavaScript.",
    },
  ],
  rows: ROUTES.map(route),
  capped: false,
  scanned: true,
  scanned_at: AT,
  needs_login: true,
}

const EMPTY_ROUTES: RouteCoverage = {
  ...API_ROUTES,
  read: false,
  routes: 0,
  reached: 0,
  not_reached: 0,
  params: 0,
  openapi: '',
  openapi_files: [],
  not_in_openapi: 0,
  only_in_openapi: 0,
  parts: [],
  reasons: [],
  rows: [],
  needs_login: false,
}

export const routesOf = (id: number): RouteCoverage => (id === API ? API_ROUTES : EMPTY_ROUTES)

const SHOP_AI: AiInventory = {
  read: true,
  repo: 'harborgoods-example/shop',
  commit: '9e1b7d2',
  code_at: CODE_AT,
  new: 2,
  compared: true,
  sdks: [
    {
      label: 'Vercel AI SDK',
      maker: 'Vercel',
      package: 'ai',
      version: '4.3.16',
      files: 6,
      file: 'src/app/api/chat/route.ts',
      agents: [],
      new: false,
    },
    {
      label: 'OpenAI provider',
      maker: 'OpenAI',
      package: '@ai-sdk/openai',
      version: '1.3.22',
      files: 3,
      file: 'src/app/api/chat/route.ts',
      agents: [],
      new: false,
    },
    {
      label: 'Anthropic SDK',
      maker: 'Anthropic',
      package: '@anthropic-ai/sdk',
      version: '0.52.0',
      files: 1,
      file: 'src/lib/summarise.ts',
      agents: [],
      new: true,
    },
  ],
  models: [
    {
      name: 'gpt-4.1-mini',
      maker: 'OpenAI',
      use: 'chat',
      file: 'src/app/api/chat/route.ts',
      line: 18,
      env: false,
      new: false,
    },
    {
      name: 'text-embedding-3-small',
      maker: 'OpenAI',
      use: 'embeddings',
      file: 'scripts/embed-products.ts',
      line: 22,
      env: false,
      new: false,
    },
    {
      name: 'claude-haiku-4-5',
      maker: 'Anthropic',
      use: 'chat',
      file: 'src/lib/summarise.ts',
      line: 9,
      env: false,
      new: true,
    },
    {
      name: 'process.env.SUPPORT_MODEL',
      maker: '',
      use: '',
      file: 'src/agents/support/graph.ts',
      line: 11,
      env: true,
      new: false,
    },
  ],
  frameworks: [
    {
      label: 'LangGraph',
      maker: 'LangChain',
      package: '@langchain/langgraph',
      version: '0.2.74',
      files: 1,
      file: 'src/agents/support/graph.ts',
      agents: ['support'],
      new: false,
    },
  ],
  tools: [
    {
      name: 'searchProducts',
      what: 'Reads the products table',
      tags: [],
      file: 'src/agents/support/tools.ts',
      line: 12,
      new: false,
    },
    {
      name: 'lookupOrder',
      what: 'Reads orders and customers',
      tags: ['Personal data'],
      file: 'src/agents/support/tools.ts',
      line: 31,
      new: false,
    },
    {
      name: 'issueRefund',
      what: 'Calls Stripe refunds',
      tags: ['Changes data', 'Money'],
      file: 'src/agents/support/tools.ts',
      line: 58,
      new: false,
    },
    {
      name: 'sendEmail',
      what: 'Sends through SendGrid',
      tags: ['Sends out'],
      file: 'src/agents/support/tools.ts',
      line: 84,
      new: false,
    },
    {
      name: 'fetchUrl',
      what: 'Fetches any address',
      tags: ['Reaches the internet'],
      file: 'src/agents/support/tools.ts',
      line: 103,
      new: false,
    },
  ],
  mcp: [
    {
      name: 'github',
      package: '@modelcontextprotocol/server-github',
      version: '2025.4.8',
      file: '.cursor/mcp.json',
      new: false,
    },
    {
      name: 'postgres',
      package: '@modelcontextprotocol/server-postgres',
      version: '0.6.2',
      file: '.mcp.json',
      new: false,
    },
    { name: 'stripe', package: '@stripe/mcp', version: 'latest', file: '.mcp.json', new: false },
  ],
}

const NO_AI: AiInventory = {
  ...SHOP_AI,
  read: true,
  new: 0,
  compared: false,
  sdks: [],
  models: [],
  frameworks: [],
  tools: [],
  mcp: [],
}

export const aiOf = (id: number): AiInventory => (id === SHOP ? SHOP_AI : NO_AI)

const AI_COUNT =
  SHOP_AI.sdks.length +
  SHOP_AI.models.length +
  SHOP_AI.frameworks.length +
  SHOP_AI.tools.length +
  SHOP_AI.mcp.length

/** The Routes and AI tab counts for the short lists. */
export const extraCounts = (id: number) => ({
  routes: id === API ? API_ROUTES.rows.length : 0,
  ai: id === SHOP ? AI_COUNT : 0,
})

const scored = (
  score: number,
  note: string,
  review: number,
  signed: number | null,
): PackageHealth => ({
  state: 'scored',
  score,
  code_review: review,
  signed_releases: signed,
  maintained: score > 5 ? 10 : 0,
  branch_protection: null,
  note,
  repo: '',
})

const HEALTH: Record<string, PackageHealth> = {
  next: scored(8.9, 'Reviewed, signed releases, maintained', 10, 10),
  lodash: scored(5.1, 'No recent activity', 7, null),
  react: scored(8.4, 'Reviewed, maintained', 10, null),
  'react-dom': scored(8.4, 'Reviewed, maintained', 10, null),
  stripe: scored(7.6, 'Reviewed, maintained', 9, null),
  pg: scored(6.2, 'Releases not signed · branch not protected', 6, 0),
  zod: scored(7.3, 'Reviewed, maintained', 8, null),
  swr: scored(6.8, 'Reviewed, maintained', 8, null),
  clsx: scored(3.9, 'No code review', 0, null),
  'date-fns': scored(7.1, 'Reviewed, maintained', 8, null),
}

/** The demo's package health: the lookup is on and has scored the shop's packages. */
export const HEALTH_AT = '2026-11-27T07:30:00Z'

export function withHealth(row: PackageRow): PackageRow {
  return {
    ...row,
    health: HEALTH[row.name] ?? { state: 'unlisted', score: null, note: '', repo: '' },
  }
}

export const PACKAGE_HEALTH_SETTING = { on: true, last_at: HEALTH_AT, packages: 412 }
