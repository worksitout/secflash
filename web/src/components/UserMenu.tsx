// UserMenu: the logged-in email at the foot of the sidebar. Its dropdown holds a quick theme
// toggle (dark / light / system), Integrations (opens the pop-up once the menu has closed), a link
// to Settings, and Log out (POST /api/auth/logout). Docs is in the main sidebar's Resources group.
// On the collapsed sidebar rail the trigger shows the email's first letter.
// Uses: ui/dropdown-menu, hooks.useMe, api client, react-query, lib/theme, lib/sidebar,
// lib/integrationsLink. Used by: Sidebar.
import { useQueryClient } from '@tanstack/react-query'
import { EllipsisVertical, LogOut, Monitor, Moon, PlugZap, Settings, Sun } from 'lucide-react'
import { useRef, useState } from 'react'
import { useNavigate } from 'react-router'
import { api, call } from '@/api/client'
import { useMe } from '@/api/hooks'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { useIntegrationsModal } from '@/lib/integrationsLink'
import { useSidebarNarrow } from '@/lib/sidebar'
import { getChoice, setChoice, type ThemeChoice } from '@/lib/theme'
import { cn } from '@/lib/utils'

const THEMES = [
  ['dark', 'Dark', Moon],
  ['light', 'Light', Sun],
  ['system', 'System', Monitor],
] as const

export function UserMenu() {
  const me = useMe()
  const qc = useQueryClient()
  const navigate = useNavigate()
  const narrow = useSidebarNarrow()
  const email = me.data?.email ?? 'Account'
  const [theme, setTheme] = useState<ThemeChoice>(getChoice())
  const integrations = useIntegrationsModal()
  // Integrations opens after the menu has closed, so the menu doesn't take focus back from it.
  const openIntegrations = useRef(false)

  async function logout() {
    try {
      await call(api.POST('/api/auth/logout'))
    } finally {
      qc.clear()
      navigate('/login', { replace: true })
    }
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        aria-label={narrow ? email : undefined}
        title={narrow ? email : undefined}
        className="flex h-9 w-full cursor-pointer items-center justify-between gap-2 rounded-md px-3 text-left text-sm hover:bg-hover"
      >
        {narrow ? (
          <span className="mx-auto flex size-6 items-center justify-center rounded-full bg-raised text-xs font-bold uppercase">
            {email.slice(0, 1)}
          </span>
        ) : (
          <>
            <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-raised text-xs font-bold uppercase">
              {email.slice(0, 1)}
            </span>
            <span className="flex-1 truncate">{email}</span>
            <EllipsisVertical className="size-4 shrink-0 text-muted" aria-hidden />
          </>
        )}
      </DropdownMenuTrigger>
      <DropdownMenuContent
        align="start"
        side="top"
        className="w-60"
        onCloseAutoFocus={(e) => {
          if (!openIntegrations.current) return
          openIntegrations.current = false
          e.preventDefault()
          integrations.openGrid()
        }}
      >
        <DropdownMenuLabel className="truncate">{email}</DropdownMenuLabel>
        <DropdownMenuSeparator />
        <div className="px-2 py-1.5">
          <div className="mb-1.5 px-1 text-xs text-muted">Theme</div>
          <div role="radiogroup" aria-label="Theme" className="flex gap-1">
            {THEMES.map(([value, label, Icon]) => (
              <button
                key={value}
                type="button"
                role="radio"
                aria-checked={theme === value}
                aria-label={label}
                title={label}
                onClick={() => {
                  setChoice(value)
                  setTheme(value)
                }}
                className={cn(
                  'flex flex-1 cursor-pointer items-center justify-center rounded-md border py-1.5',
                  theme === value
                    ? 'state-on border-transparent'
                    : 'border-line hover:bg-active-hover active:bg-active-press',
                )}
              >
                <Icon className="size-4" aria-hidden />
              </button>
            ))}
          </div>
        </div>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => (openIntegrations.current = true)}>
          <PlugZap aria-hidden /> Integrations
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => navigate('/settings')}>
          <Settings aria-hidden /> Settings
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={logout}>
          <LogOut aria-hidden /> Log out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}
