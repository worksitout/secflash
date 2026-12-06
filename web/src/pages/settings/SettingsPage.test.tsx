// Tests for the Settings section list: MCP is a section (third, after General) and the command bar
// opens it; Projects is no longer a Settings section, neither in the
// list nor in the command bar (which has the Project settings page, and no Projects list), and
// the old addresses (/settings/projects, /settings?tab=projects) open the Project settings page.
// Uses: vitest, @testing-library/react, react-router, SettingsPage, lib/commandItems.
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { mainCommands, settingsCommands } from '@/lib/commandItems'
import SettingsPage, { SETTINGS_SECTIONS, SettingsIndex } from './SettingsPage'

vi.mock('@/pages/mcp/McpPage', () => ({ McpPage: () => <p>The MCP section</p> }))

function show(at: string) {
  render(
    <MemoryRouter initialEntries={[at]}>
      <Routes>
        <Route path="/settings" element={<SettingsIndex />} />
        <Route path="/settings/:section" element={<SettingsPage />} />
        <Route path="/project-settings" element={<p>The Project settings page</p>} />
      </Routes>
    </MemoryRouter>,
  )
}

describe('Settings sections', () => {
  it('has MCP after General, and no Projects section', () => {
    expect(SETTINGS_SECTIONS.map((s) => s.id)).toEqual([
      'account',
      'general',
      'mcp',
      'users',
      'trash',
      'notifications',
      'appearance',
      'advanced',
      'logs',
    ])
  })

  it.each(['/settings/mcp', '/settings?tab=mcp'])('%s opens the MCP section', (at) => {
    show(at)
    expect(screen.getByText('The MCP section')).toBeInTheDocument()
  })

  it('keeps Docs and MCP in the command bar, MCP once', () => {
    const main = mainCommands()
    expect(main.find((c) => c.to === '/docs')?.label).toBe('Docs')
    expect(main.find((c) => c.to === '/settings/mcp')?.label).toBe('MCP')
    expect(settingsCommands().map((c) => c.id)).not.toContain('settings:mcp')
  })

  it('has Project settings in the command bar as a page, and no Projects list', () => {
    expect(settingsCommands().map((c) => c.id)).not.toContain('settings:projects')
    const main = mainCommands()
    expect(main.map((c) => c.to)).not.toContain('/projects')
    expect(main.find((c) => c.to === '/project-settings')?.label).toBe('Project settings')
  })

  it.each(['/settings/projects', '/settings?tab=projects'])(
    '%s opens the Project settings page',
    (at) => {
      show(at)
      expect(screen.getByText('The Project settings page')).toBeInTheDocument()
    },
  )
})
