// The demo's visitor data map. The shop: a tag manager that loads an analytics tag and an ad pixel,
// its own analytics, chat and payments (the demo's made-up companies), self-linked fonts and one
// address no list knows, across the three consent phases. The other apps have no map yet.
// Uses: api/hooks-inventory (types), demo/fixtures/world. Used by: demo/routes.
import type { DataMap, DataMapFlow } from '@/api/hooks-inventory'
import { appUrl, SHOP } from './world'

type Phase = DataMapFlow['phases'][number]

const ALL: Phase[] = ['before', 'after_no', 'after_yes']
const SHOP_URL = appUrl(SHOP)
const PAGES = [`${SHOP_URL}/`, `${SHOP_URL}/checkout`]

const flow = (
  source: string,
  sender: string,
  destination: string,
  kind: string,
  over: Partial<DataMapFlow> = {},
): DataMapFlow => ({
  source,
  sender,
  destination,
  kind,
  hashed: false,
  form: '',
  proof: 'seen',
  where: ['request'],
  phases: ALL,
  pages: PAGES,
  page_count: 2,
  requests: 4,
  issues: [],
  needs_look: false,
  ...over,
})

const GTM = 'tool:gtm'
const GA = 'tool:ga4'
const META = 'tool:meta_pixel'
const METRICS = 'company:Example Metrics'
const CHAT = 'company:Example Chat'
const PAY = 'company:Examplepay'
const FONTS = 'company:Google Fonts'
const UNKNOWN = 'host:t.px-collect.example'

const SHOP_MAP: DataMap = {
  visited: true,
  checked_at: new Date(Date.now() - 3 * 3600_000).toISOString(),
  pages: 2,
  consent: {
    banner: 'found',
    how: 'tool',
    tool: 'Cookiebot',
    said_no: true,
    said_yes: true,
    pages: PAGES,
    error: '',
  },
  searched: ['email'],
  skipped: 0,
  senders: [
    {
      id: 'own',
      name: '',
      script: `${SHOP_URL}/assets/app.js`,
      own: true,
      unknown: false,
      via: [],
    },
    {
      id: GTM,
      name: 'Google Tag Manager',
      script: 'https://www.googletagmanager.com/gtm.js',
      own: false,
      unknown: false,
      via: [],
    },
    {
      id: META,
      name: 'Meta Pixel',
      script: 'https://connect.facebook.net/en_US/fbevents.js',
      own: false,
      unknown: false,
      via: ['Google Tag Manager'],
    },
    {
      id: METRICS,
      name: 'Example Metrics',
      script: 'https://cdn.examplemetrics.example/m.js',
      own: false,
      unknown: false,
      via: [],
    },
    {
      id: CHAT,
      name: 'Example Chat',
      script: 'https://cdn.examplechat.example/widget.js',
      own: false,
      unknown: false,
      via: [],
    },
    {
      id: PAY,
      name: 'Examplepay',
      script: 'https://js.examplepay.example/v3.js',
      own: false,
      unknown: false,
      via: [],
    },
    {
      id: 'host:cdn.px-collect.example',
      name: 'cdn.px-collect.example',
      script: 'https://cdn.px-collect.example/p.js',
      own: false,
      unknown: true,
      via: ['Google Tag Manager'],
    },
  ],
  destinations: [
    {
      id: GA,
      name: 'Google Analytics 4',
      company: 'Google',
      category: 'analytics',
      hosts: ['region1.google-analytics.com'],
      country: 'US',
      in_eu: false,
      unknown: false,
      google_consent: {
        before: { ads: 'denied', analytics: 'denied' },
        after_no: { ads: 'denied', analytics: 'denied' },
        after_yes: { ads: 'granted', analytics: 'granted' },
      },
    },
    {
      id: META,
      name: 'Meta Pixel',
      company: 'Facebook',
      category: 'ad',
      hosts: ['www.facebook.com'],
      country: 'US',
      in_eu: false,
      unknown: false,
      google_consent: {},
    },
    {
      id: METRICS,
      name: 'Example Metrics',
      company: 'Example Metrics',
      category: 'analytics',
      hosts: ['in.examplemetrics.example'],
      country: 'US',
      in_eu: false,
      unknown: false,
      google_consent: {},
    },
    {
      id: CHAT,
      name: 'Example Chat',
      company: 'Example Chat',
      category: 'customer-success',
      hosts: ['api.examplechat.example'],
      country: 'DE',
      in_eu: true,
      unknown: false,
      google_consent: {},
    },
    {
      id: PAY,
      name: 'Examplepay',
      company: 'Examplepay',
      category: 'utility',
      hosts: ['js.examplepay.example'],
      country: 'IE',
      in_eu: true,
      unknown: false,
      google_consent: {},
    },
    {
      id: FONTS,
      name: 'Google Fonts',
      company: 'Google',
      category: 'cdn',
      hosts: ['fonts.gstatic.com'],
      country: 'US',
      in_eu: false,
      unknown: false,
      google_consent: {},
    },
    {
      id: UNKNOWN,
      name: 't.px-collect.example',
      company: '',
      category: '',
      hosts: ['t.px-collect.example'],
      country: 'SG',
      in_eu: false,
      unknown: true,
      google_consent: {},
    },
  ],
  flows: [
    flow('user', META, META, 'email', {
      hashed: true,
      form: 'sha256',
      proof: 'proven',
      where: ['address'],
      phases: ['after_yes'],
      pages: [PAGES[1]],
      page_count: 1,
      requests: 1,
      needs_look: true,
    }),
    flow('page', GTM, GA, 'page_address_id', { where: ['address'], needs_look: true }),
    flow('visitor', GTM, GA, 'visitor_id', { where: ['cid'], needs_look: true }),
    flow('page', GTM, GA, 'page_address', { where: ['dl'] }),
    flow('page', GTM, GA, 'ip'),
    flow('visitor', METRICS, METRICS, 'own_cookie', { where: ['cookie'], needs_look: true }),
    flow('visitor', METRICS, METRICS, 'visitor_id', { where: ['cookie _bm_id'], needs_look: true }),
    flow('page', METRICS, METRICS, 'page_address', { where: ['body'] }),
    flow('page', METRICS, METRICS, 'ip'),
    flow('page', META, META, 'page_address', { where: ['address'], phases: ['after_yes'] }),
    flow('page', META, META, 'ip', { phases: ['after_yes'] }),
    flow('visitor', 'host:cdn.px-collect.example', UNKNOWN, 'visitor_id', {
      where: ['cookie _bm_id'],
      phases: ['before', 'after_yes'],
      needs_look: true,
    }),
    flow('page', 'host:cdn.px-collect.example', UNKNOWN, 'ip', { phases: ['before', 'after_yes'] }),
    flow('page', CHAT, CHAT, 'ip', { pages: [PAGES[0]], page_count: 1 }),
    flow('page', PAY, PAY, 'ip', { pages: [PAGES[1]], page_count: 1 }),
    flow('page', 'own', FONTS, 'ip'),
  ],
}

const NOT_VISITED: DataMap = {
  visited: false,
  checked_at: null,
  pages: 0,
  consent: null,
  searched: [],
  skipped: 0,
  senders: [],
  destinations: [],
  flows: [],
}

export const dataMapOf = (id: number): DataMap => (id === SHOP ? SHOP_MAP : NOT_VISITED)
