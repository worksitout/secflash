// The demo's Protections page: the real list (protections-page-data) with the states the demo box,
// its three apps and its one repo would give. They match the Server page's demo (fixtures/servers):
// what is on there is on here, and a tool the box doesn't use has no state.
// Uses: api/schema, demo/fixtures (protections-page-data, time, world). Used by: demo/routes.
import type { components } from '@/api/schema'
import { CATEGORY_SEED, type StateField, TOOL_SEED } from './protections-page-data'
import { ago } from './time'
import { APP_BASES } from './world'

type Page = components['schemas']['ProtectionsPage']
type Tool = Page['tools'][number]
type State = Partial<Pick<Tool, StateField>>

const LABEL = { on: 'On', off: 'Off', attention: 'Needs attention' } as const
const server = (state: 'on' | 'off', detail = ''): State => ({
  state,
  state_label: LABEL[state],
  detail,
  checked_at: ago(20),
  checkable: true,
})
const [shop, docs, api] = APP_BASES.map((a) => a.host ?? a.name)
const REPO = APP_BASES.find((a) => a.repo)?.repo ?? ''

const STATES: Record<string, State> = {
  cloudflare: {
    state: 'attention',
    state_label: 'On for 2 of 3 apps',
    parts: [
      { name: shop, state: 'on' },
      { name: docs, state: 'on' },
      { name: api, state: 'off' },
    ],
  },
  sshkeys: server('on'),
  fail2ban: { checkable: true },
  crowdsec: server('on'),
  tailscale: { checkable: true },
  wireguard: server('off', 'SSH still answers from the internet on port 22.'),
  patches: server('on'),
  ufw: server('on'),
  aide: server('off', 'AIDE isn’t installed on this server.'),
  diun: server('off', 'Diun isn’t running on this server.'),
  restic: server('on'),
  dependabot: {
    state: 'on',
    state_label: LABEL.on,
    parts: [{ name: REPO, state: 'on' }],
    checked_at: ago(6),
    checkable: true,
  },
  pushprotect: {
    state: 'attention',
    state_label: LABEL.attention,
    parts: [{ name: REPO, state: 'attention' }],
    checked_at: ago(6),
    checkable: true,
  },
  dmarc: {
    state: 'on',
    state_label: LABEL.on,
    parts: [shop, docs, api].map((name) => ({ name, state: 'on' as const })),
  },
  dnssec: {
    state: 'off',
    state_label: LABEL.off,
    parts: [shop, docs, api].map((name) => ({ name, state: 'off' as const })),
  },
  healthchecks: { state: 'on', state_label: LABEL.on },
}

export const protectionsPage = (): Page => ({
  categories: CATEGORY_SEED,
  tools: TOOL_SEED.map((seed) => ({
    ...seed,
    state: null,
    state_label: '',
    detail: '',
    parts: [],
    checked_at: null,
    checkable: false,
    checking: false,
    ...STATES[seed.id],
  })),
})
