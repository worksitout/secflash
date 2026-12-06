// Tests for Settings → Advanced: an admin gets the image scans, key checks, package health, report
// PDF and metrics endpoint cards (each has its own tests), and a member only the "Admins only" note.
// Uses: vitest, @testing-library/react, AdvancedTab, AdminOnly (RoleContext). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { RoleContext } from '@/components/AdminOnly'
import { AdvancedTab } from './AdvancedTab'

vi.mock('./ImageScansCard', () => ({ ImageScansCard: () => <div>image scans card</div> }))
vi.mock('./KeyChecksCard', () => ({ KeyChecksCard: () => <div>key checks card</div> }))
vi.mock('./PackageHealthCard', () => ({
  PackageHealthCard: () => <div>package health card</div>,
}))
vi.mock('./PdfBrandingCard', () => ({ PdfBrandingCard: () => <div>report pdf card</div> }))
vi.mock('./MetricsCard', () => ({ MetricsCard: () => <div>metrics card</div> }))

describe('AdvancedTab', () => {
  it('shows an admin the five cards', () => {
    render(<AdvancedTab />)
    for (const card of [
      'image scans card',
      'key checks card',
      'package health card',
      'report pdf card',
      'metrics card',
    ])
      expect(screen.getByText(card)).toBeInTheDocument()
  })

  it('shows a member only the note', () => {
    render(
      <RoleContext.Provider value={false}>
        <AdvancedTab />
      </RoleContext.Provider>,
    )
    expect(screen.getByText(/Admins only/)).toBeInTheDocument()
    expect(screen.queryByText('metrics card')).not.toBeInTheDocument()
  })
})
