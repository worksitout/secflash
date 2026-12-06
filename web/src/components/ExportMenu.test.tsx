// Tests for the Export menu: download links carry the page's filters (lists repeat their key,
// empty values drop out), the menu lists one download link per file, and the page's own actions
// (the report's PDF) come first.
// Uses: vitest, @testing-library/react, ExportMenu. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { ExportMenu, exportUrl } from './ExportMenu'

describe('ExportMenu', () => {
  it('builds download links with the filters', () => {
    expect(
      exportUrl('/api/issues/export', {
        status: ['open', 'fixed'],
        q: 'csp',
        app_id: 3,
        severity: undefined,
        project_id: null,
        category: '',
        format: 'csv',
      }),
    ).toBe('/api/issues/export?status=open&status=fixed&q=csp&app_id=3&format=csv')
    expect(exportUrl('/api/events/export', {})).toBe('/api/events/export')
  })

  it('lists a download link per file', async () => {
    const user = userEvent.setup()
    render(
      <ExportMenu
        files={[
          { label: 'CSV', href: '/api/issues/export?format=csv' },
          { label: 'JSON', href: '/api/issues/export?format=json' },
        ]}
      />,
    )
    await user.click(screen.getByRole('button', { name: /Export/ }))
    const csv = await screen.findByRole('menuitem', { name: 'CSV' })
    expect(csv).toHaveAttribute('href', '/api/issues/export?format=csv')
    expect(csv).toHaveAttribute('download')
    expect(screen.getByRole('menuitem', { name: 'JSON' })).toBeInTheDocument()
  })

  it('lists the page’s own actions first, and runs one when picked', async () => {
    const user = userEvent.setup()
    const pdf = vi.fn()
    render(
      <ExportMenu
        actions={[{ label: 'PDF', hint: 'Save as PDF', onSelect: pdf }]}
        files={[{ label: 'JSON', href: '/x?format=json' }]}
      />,
    )
    await user.click(screen.getByRole('button', { name: /Export/ }))
    const items = await screen.findAllByRole('menuitem')
    expect(items.map((i) => i.textContent)).toEqual(['PDFSave as PDF', 'JSON'])
    await user.click(items[0])
    expect(pdf).toHaveBeenCalledTimes(1)
  })
})
