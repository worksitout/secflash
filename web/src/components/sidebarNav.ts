// The sidebars' menu lists: the main sidebar's groups (MAIN), the app sidebar's pages (APP) and
// the settings sections (SETTINGS), each item a path, its label and its Lucide icon.
// Uses: lucide-react. Used by: Sidebar (MainSidebar, AppSidebar, SettingsSidebar).
import {
  Activity,
  BookOpen,
  Bot,
  Cloud,
  History,
  Bell,
  Boxes,
  ChartNetwork,
  Palette,
  Wrench,
  User,
  Users,
  Gauge,
  Mail,
  MessageSquareCode,
  Globe,
  Home,
  type LucideIcon,
  FileText,
  ScanEye,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldPlus,
  SlidersHorizontal,
  Trash2,
  TriangleAlert,
} from 'lucide-react'

export type NavItem = [string, string, LucideIcon]

// The main sidebar in labelled groups: Home, then what you have (Systems: Apps, Servers, Cloud),
// then the security work and what it surfaces (Security: Monitoring, Issues, Reports,
// Alerts), then what helps (Resources: Protections, Agent prompts, Docs, and the Cyberwiki as a
// link out once its address is set). Settings lives in the account menu (UserMenu); Docs is also
// behind the help button in the header strip. Reports (one per scan) replaced Scans; the old
// Activity log moved into Settings as "Logs".
export const MAIN: { label?: string; items: NavItem[] }[] = [
  {
    items: [['/', 'Home', Home]],
  },
  {
    label: 'Systems',
    items: [
      ['/apps', 'Apps', Globe],
      ['/servers', 'Servers', Server],
      ['/cloud', 'Cloud', Cloud],
    ],
  },
  {
    label: 'Security',
    items: [
      ['/monitoring', 'Monitoring', Shield],
      ['/issues', 'Issues', TriangleAlert],
      ['/reports', 'Reports', FileText],
      ['/alerts', 'Alerts', Bell],
    ],
  },
  {
    label: 'Resources',
    items: [
      ['/protections', 'Protections', ShieldPlus],
      ['/agent-prompts', 'Agent prompts', MessageSquareCode],
      ['/docs', 'Docs', BookOpen],
    ],
  },
]

export const SETTINGS: [string, string, LucideIcon][] = [
  ['account', 'Account', User],
  ['general', 'General', SlidersHorizontal],
  ['mcp', 'MCP', Bot],
  ['users', 'Users', Users],
  ['trash', 'Trash', Trash2],
  ['notifications', 'Notifications', Bell],
  ['appearance', 'Appearance', Palette],
  ['advanced', 'Advanced', Wrench],
  ['logs', 'Logs', History],
]

// The app sidebar, ten pages: Overview, Issues (the Issues list kept to the app), Reports and
// Visuals on their own, then the report's four groups (Results: Security, Exposure, Speed, Email
// and domain), what watches the app all the time (Monitoring: Uptime and SSL), and App settings set
// off by a divider. Privacy and scripts and Code are sections of the Security page, as in the
// report.
export const APP: { label?: string; items: NavItem[] }[] = [
  {
    items: [
      ['overview', 'Overview', ShieldCheck],
      ['issues', 'Issues', TriangleAlert],
      ['reports', 'Reports', FileText],
      ['visuals', 'Visuals', ChartNetwork],
    ],
  },
  {
    label: 'Results',
    items: [
      ['security', 'Security', ShieldAlert],
      ['exposure', 'Exposure', ScanEye],
      ['speed', 'Speed', Gauge],
      ['email', 'Email and domain', Mail],
    ],
  },
  { label: 'Monitoring', items: [['uptime', 'Uptime and SSL', Activity]] },
  { items: [['inventory', 'Inventory', Boxes]] },
  { items: [['settings', 'App settings', Settings]] },
]
