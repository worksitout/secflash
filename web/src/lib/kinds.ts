// Kinds: what sort of thing a row is (a language, a database, an alert channel), each with a Lucide
// icon and one of the six kind colours (the chart colours in tokens.css), so a list can be scanned
// by kind. A kind colour never says good or bad; severity has its own colours.
// STACK_ORDER is the order of the Inventory tech stack's groups, by the API's "what" label.
// Uses: lucide-react. Used by: components/Logo, pages/app/InventoryStack, and the lists that
// show a kind icon (dependencies, third parties, alert channels, MCP clients, What ran).
import {
  Bell,
  Blocks,
  Bot,
  Braces,
  Bug,
  CreditCard,
  Database,
  FileBadge,
  GitBranch,
  Globe,
  Hammer,
  KeyRound,
  type LucideIcon,
  Mail,
  Package,
  Server,
  Share2,
  Smartphone,
  ShieldCheck,
  SquareTerminal,
  Ticket,
} from 'lucide-react'

export type Tone = 1 | 2 | 3 | 4 | 5 | 6

export interface Kind {
  icon: LucideIcon
  tone: Tone
}

/** Icon and tile classes per tone. Spelled out so Tailwind sees every class. */
export const TONE_TEXT: Record<Tone, string> = {
  1: 'text-kind-1',
  2: 'text-kind-2',
  3: 'text-kind-3',
  4: 'text-kind-4',
  5: 'text-kind-5',
  6: 'text-kind-6',
}
export const TONE_TILE: Record<Tone, string> = {
  1: 'bg-kind-1/12 text-kind-1',
  2: 'bg-kind-2/12 text-kind-2',
  3: 'bg-kind-3/12 text-kind-3',
  4: 'bg-kind-4/12 text-kind-4',
  5: 'bg-kind-5/12 text-kind-5',
  6: 'bg-kind-6/12 text-kind-6',
}

// Tones by family: 1 code, 6 data, 5 AI, 3 where it runs, 2 protection, 4 outside services.
export const KINDS = {
  language: { icon: Braces, tone: 1 },
  framework: { icon: Blocks, tone: 1 },
  mobile: { icon: Smartphone, tone: 1 },
  build: { icon: Hammer, tone: 1 },
  package: { icon: Package, tone: 1 },
  repo: { icon: GitBranch, tone: 1 },
  database: { icon: Database, tone: 6 },
  ai: { icon: Bot, tone: 5 },
  client: { icon: SquareTerminal, tone: 5 },
  hosting: { icon: Server, tone: 3 },
  domain: { icon: Globe, tone: 3 },
  firewall: { icon: ShieldCheck, tone: 2 },
  certificate: { icon: FileBadge, tone: 2 },
  login: { icon: KeyRound, tone: 2 },
  email: { icon: Mail, tone: 4 },
  payments: { icon: CreditCard, tone: 4 },
  errors: { icon: Bug, tone: 4 },
  channel: { icon: Bell, tone: 4 },
  tracker: { icon: Ticket, tone: 6 },
  thirdParty: { icon: Share2, tone: 4 },
} satisfies Record<string, Kind>

export type KindName = keyof typeof KINDS

/** The tech stack's groups in reading order: the API's "what" label and its kind. */
export const STACK_ORDER: [what: string, kind: KindName][] = [
  ['Language', 'language'],
  ['Framework', 'framework'],
  ['Mobile framework', 'mobile'],
  ['Build tool', 'build'],
  ['Database', 'database'],
  ['Database tool', 'database'],
  ['AI', 'ai'],
  ['Login', 'login'],
  ['Payments', 'payments'],
  ['Hosting', 'hosting'],
  ['Runs on', 'hosting'],
  ['Web server', 'hosting'],
  ['CDN', 'hosting'],
  ['CDN and firewall', 'firewall'],
  ['Web firewall', 'firewall'],
  ['SSL certificates', 'certificate'],
  ['Email', 'email'],
  ['Error tracking', 'errors'],
]
