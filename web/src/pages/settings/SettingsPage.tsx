// SettingsPage (/settings/:section): Settings is its own area with its own sidebar (SettingsSidebar),
// one page per section: account, general (backups, data retention), mcp (the MCP page: connect a
// client, tokens, defaults and approvals, with its own second sidebar), users, trash,
// notifications (alert kinds and each channel's rule), appearance, advanced (image scans,
// report PDFs, the metrics endpoint), logs. /settings and the old /settings?tab=...
// links redirect to the right section (alerts became notifications, also as /settings/alerts).
// MCP was a page of its own (/mcp) and came back as a section; App.tsx sends /mcp links here.
// Projects became the Project settings page: the old /settings/projects and
// /settings?tab=projects open it.
// Integrations is a pop-up now: the old /settings/integrations (and api-keys, ?open=<id>) opens it
// on Home. An unknown section says so (NotFound).
// Uses: react-router, PageHeader, NotFound, lib/integrationsLink, McpPage, the section components.
// Used by: src/App.tsx routes.
import { Navigate, useParams, useSearchParams } from 'react-router'
import { NotFound } from '@/components/NotFound'
import { PageHeader } from '@/components/PageHeader'
import { integrationsHome } from '@/lib/integrationsLink'
import { McpPage } from '@/pages/mcp/McpPage'
import { AccountTab } from './AccountTab'
import { AdvancedTab } from './AdvancedTab'
import { NotificationsTab } from './NotificationsTab'
import { AppearanceTab } from './AppearanceTab'
import { GeneralTab } from './GeneralTab'
import { LogsTab } from './LogsTab'
import { TrashTab } from './TrashTab'
import { UsersTab } from './UsersTab'

export const SETTINGS_SECTIONS = [
  { id: 'account', title: 'Account' },
  { id: 'general', title: 'General' },
  { id: 'mcp', title: 'MCP' },
  { id: 'users', title: 'Users' },
  { id: 'trash', title: 'Trash' },
  { id: 'notifications', title: 'Notifications' },
  { id: 'appearance', title: 'Appearance' },
  { id: 'advanced', title: 'Advanced' },
  { id: 'logs', title: 'Logs' },
] as const

const RENAMED: Record<string, string> = { alerts: 'notifications' }
/** Old sections that became the Integrations pop-up. */
const TO_INTEGRATIONS = new Set(['integrations', 'api-keys'])
/** Old sections that became pages of their own. */
const MOVED: Record<string, string> = { projects: '/project-settings' }

const CONTENT: Record<string, () => React.ReactNode> = {
  account: () => <AccountTab />,
  general: () => <GeneralTab />,
  mcp: () => <McpPage />,
  users: () => <UsersTab />,
  trash: () => <TrashTab />,
  notifications: () => <NotificationsTab />,
  appearance: () => <AppearanceTab />,
  advanced: () => <AdvancedTab />,
  logs: () => <LogsTab />,
}

/** /settings and /settings?tab=x land on /settings/x. */
export function SettingsIndex() {
  const [params] = useSearchParams()
  const asked = params.get('tab') ?? ''
  if (TO_INTEGRATIONS.has(asked))
    return <Navigate to={integrationsHome(params.get('open'))} replace />
  if (Object.hasOwn(MOVED, asked)) return <Navigate to={MOVED[asked]} replace />
  const wanted = RENAMED[asked] ?? asked
  const target = wanted in CONTENT ? wanted : 'account'
  return <Navigate to={`/settings/${target}`} replace />
}

export default function SettingsPage() {
  const { section = '' } = useParams()
  const [params] = useSearchParams()
  if (TO_INTEGRATIONS.has(section))
    return <Navigate to={integrationsHome(params.get('open'))} replace />
  if (Object.hasOwn(MOVED, section)) return <Navigate to={MOVED[section]} replace />
  if (Object.hasOwn(RENAMED, section))
    return <Navigate to={`/settings/${RENAMED[section]}`} replace />
  const meta = SETTINGS_SECTIONS.find((s) => s.id === section)
  if (!meta)
    return (
      <NotFound
        title="Settings page not found"
        text={`Settings has no "${section}" page.`}
        ways={[
          { to: '/settings/account', label: 'Go to Settings' },
          { to: '/', label: 'Home' },
        ]}
      />
    )
  // MCP keeps its own layout: a second sidebar for its parts, wider than a plain section.
  if (section === 'mcp') return CONTENT.mcp()
  return (
    <div className="max-w-4xl">
      <PageHeader title={meta.title} />
      {CONTENT[section]()}
    </div>
  )
}
