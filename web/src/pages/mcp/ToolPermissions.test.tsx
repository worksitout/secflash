// Tests for ToolPermissions and ModeControl: each tool row is a radio group of three icon buttons
// (Allow, Ask first, Block) with the chosen one checked, hovering shows the meaning as a tooltip,
// arrow keys move the choice, a group's choice sets all its tools (skipping Ask first where a tool
// can't ask), get_approvals can't be Ask first, and the presets and custom text follow the modes.
// Uses: vitest, @testing-library/react, testCatalogue. Used by: `pnpm test`.
import { fireEvent, render, screen, within } from '@testing-library/react'
import { useState } from 'react'
import type { McpModes } from '@/api/hooks-mcp'
import { catalogue } from './testCatalogue'
import { ToolPermissions, accessOf, accessText, presetModes, scopeOf } from './ToolPermissions'

let last: McpModes = {}

function Harness({ start }: { start: McpModes }) {
  const [modes, setModes] = useState(start)
  return (
    <ToolPermissions
      catalogue={catalogue}
      modes={modes}
      onChange={(m) => {
        last = m
        setModes(m)
      }}
    />
  )
}

const group = (name: string) => screen.getByRole('radiogroup', { name: `${name} permission` })
const radio = (name: string, mode: string) => within(group(name)).getByRole('radio', { name: mode })

describe('ToolPermissions', () => {
  it('shows three choices per tool with their meaning on hover', async () => {
    render(<Harness start={presetModes(catalogue, 'read')} />)
    expect(radio('get_apps', 'Allow')).toHaveAttribute('aria-checked', 'true')
    expect(radio('add_app', 'Block')).toHaveAttribute('aria-checked', 'true')
    expect(screen.getByText(/waits for your approval · max 10 an hour/)).toBeInTheDocument()
    fireEvent.focus(radio('add_app', 'Ask first'))
    expect(
      (await screen.findAllByText('Ask first: waits for your OK in SecFlash')).length,
    ).toBeGreaterThan(0)
  })

  it('changes a tool, a whole group, and moves with the arrow keys', () => {
    render(<Harness start={presetModes(catalogue, 'read')} />)
    fireEvent.click(radio('run_scan', 'Ask first'))
    expect(last.run_scan).toBe('ask')
    expect(screen.getByText(/Custom: 3 allowed, 1 ask first, 1 blocked/)).toBeInTheDocument()

    fireEvent.keyDown(radio('run_scan', 'Ask first'), { key: 'ArrowRight' })
    expect(last.run_scan).toBe('block')
    expect(radio('run_scan', 'Block')).toHaveFocus()

    // Ask first for the whole Read group leaves get_approvals as it was.
    fireEvent.click(radio('All Read', 'Ask first'))
    expect(last).toMatchObject({ get_apps: 'ask', get_app: 'ask', get_approvals: 'allow' })
    expect(radio('get_approvals', 'Ask first')).toHaveAttribute('aria-disabled', 'true')
    fireEvent.click(radio('get_approvals', 'Ask first'))
    expect(last.get_approvals).toBe('allow')

    fireEvent.click(screen.getByRole('button', { name: 'Careful' }))
    expect(screen.getByRole('button', { name: 'Careful' })).toHaveAttribute('aria-pressed', 'true')
    expect(radio('All Change', 'Ask first')).toHaveAttribute('aria-checked', 'true')
  })

  it('maps modes to the API form and plain words', () => {
    expect(scopeOf(presetModes(catalogue, 'careful'), catalogue)).toBe('careful')
    expect(accessOf(presetModes(catalogue, 'full'), catalogue)).toEqual({ scope: 'full' })
    const mixed = { ...presetModes(catalogue, 'careful'), run_scan: 'block' as const }
    expect(accessOf(mixed, catalogue)).toEqual({ scope: 'custom', modes: mixed })
    expect(accessText('custom', mixed)).toBe('Custom · 3 allowed · 1 ask first')
    expect(accessText('careful', mixed)).toBe('Careful')
    expect(accessText('checks', {})).toBe('Editor and installs')
  })
})
