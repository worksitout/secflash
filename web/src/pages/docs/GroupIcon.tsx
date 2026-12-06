// GroupIcon: the Lucide icon for a docs group, from the icon name in the content data (DOC_GROUPS).
// A name with no entry falls back to a book. Decorative (aria-hidden): the label beside it names it.
// Uses: lucide-react. Used by: DocsNav, DocsMap, docs/prose (DocHeader).
import {
  Bell,
  BookOpen,
  Bot,
  CircleHelp,
  ListChecks,
  type LucideIcon,
  Radar,
  Rocket,
  Server,
  ShieldCheck,
  Wrench,
} from 'lucide-react'
import { createElement } from 'react'

const ICONS: Record<string, LucideIcon> = {
  rocket: Rocket,
  radar: Radar,
  'list-checks': ListChecks,
  server: Server,
  'shield-check': ShieldCheck,
  bot: Bot,
  bell: Bell,
  wrench: Wrench,
  'help-circle': CircleHelp,
}

export function GroupIcon({ name, className }: { name?: string; className?: string }) {
  return createElement((name && ICONS[name]) || BookOpen, { className, 'aria-hidden': true })
}
