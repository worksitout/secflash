// Tests for Settings → Advanced → Report PDFs: the saved name and paper size show and save (the
// name trimmed), Save is off until something changed, a PNG is sent as base64, a file that isn't
// a PNG or is over 200 KB is refused before it is sent, and a saved logo can be removed.
// Uses: vitest, @testing-library/react, PdfBrandingCard. Used by: `pnpm test`.
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { PdfBranding } from '@/api/hooks-pdf'
import { LOGO_MAX_BYTES, PdfBrandingCard } from './PdfBrandingCard'
import { pickOption } from '@/test/select'

const save = vi.fn()
const saveLogo = vi.fn()
let data: PdfBranding

vi.mock('@/api/hooks-pdf', () => ({
  usePdfBranding: () => ({ data, isLoading: false }),
  useSavePdfBranding: () => ({ mutate: save, isPending: false }),
  useSavePdfLogo: () => ({ mutate: saveLogo, isPending: false }),
}))
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }))
vi.mock('sonner', () => ({ toast }))

const pick = (file: File) =>
  fireEvent.change(screen.getByLabelText('Logo'), { target: { files: [file] } })

beforeEach(() => {
  data = { name: '', logo: null, paper: 'a4' }
  vi.clearAllMocks()
})

describe('PdfBrandingCard', () => {
  it('saves the name and paper size once something changed', async () => {
    const user = userEvent.setup()
    render(<PdfBrandingCard />)
    const button = screen.getByRole('button', { name: 'Save' })
    expect(button).toBeDisabled()
    await user.type(screen.getByLabelText('Name in the PDF header'), '  Northwind Security ')
    await pickOption(user, screen.getByLabelText('Paper'), 'letter')
    await user.click(button)
    expect(save.mock.calls[0][0]).toEqual({ name: 'Northwind Security', paper: 'letter' })
  })

  it('sends a PNG as base64', async () => {
    render(<PdfBrandingCard />)
    expect(screen.queryByRole('img')).toBeNull()
    pick(new File([new Uint8Array([137, 80, 78, 71])], 'logo.png', { type: 'image/png' }))
    await waitFor(() => expect(saveLogo).toHaveBeenCalled())
    expect(saveLogo.mock.calls[0][0]).toBe('iVBORw==')
  })

  it('refuses a file that is not a PNG or is too large, before sending it', () => {
    render(<PdfBrandingCard />)
    pick(new File(['<svg/>'], 'logo.svg', { type: 'image/svg+xml' }))
    expect(toast.error).toHaveBeenCalledWith('The logo must be a PNG file.')
    pick(new File([new Uint8Array(LOGO_MAX_BYTES + 1)], 'big.png', { type: 'image/png' }))
    expect(toast.error).toHaveBeenCalledWith('The logo is at most 200 KB.')
    expect(saveLogo).not.toHaveBeenCalled()
  })

  it('shows a saved logo and removes it', async () => {
    data = { name: 'Northwind', logo: 'data:image/png;base64,AAAA', paper: 'a4' }
    render(<PdfBrandingCard />)
    expect(screen.getByRole('img')).toHaveAttribute('src', 'data:image/png;base64,AAAA')
    expect(screen.getByRole('button', { name: 'Replace' })).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Remove' }))
    expect(saveLogo.mock.calls[0][0]).toBeNull()
  })
})
