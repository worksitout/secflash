// Tests for App settings → Custom request header: a stored value shows only as Set, saving sends
// the name with the value, Clear removes both, the API's refusal is shown, and the help says
// PageSpeed can't send it.
// Uses: vitest, @testing-library/react, CustomHeaderBlock (hooks mocked). Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { App } from '@/api/types'
import { CustomHeaderBlock, PAGESPEED_NOTE } from './CustomHeaderBlock'

const mutateAsync = vi.fn()
// When set, the save fails with this (a plain function, so vitest doesn't track the rejection).
let refusal: unknown = null
vi.mock('@/api/hooks', () => ({
  useUpdateApp: () => ({
    mutateAsync: async (body: unknown) => {
      const out: unknown = mutateAsync(body)
      if (refusal) throw refusal
      return out
    },
    isPending: false,
  }),
}))
vi.mock('@/lib/unsaved', () => ({ useUnsaved: () => undefined }))

const base = { id: 4, custom_header_name: null, custom_header_set: false } as unknown as App

beforeEach(() => {
  mutateAsync.mockReset()
  refusal = null
})

describe('CustomHeaderBlock', () => {
  it('saves the name with the value', async () => {
    const user = userEvent.setup()
    mutateAsync.mockResolvedValue({
      ...base,
      custom_header_name: 'x-bypass',
      custom_header_set: true,
    })
    render(<CustomHeaderBlock app={base} />)
    await user.type(screen.getByLabelText('Header name'), 'x-bypass')
    await user.type(screen.getByLabelText('Value'), 'secret-1')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(mutateAsync).toHaveBeenCalledWith({
      custom_header_name: 'x-bypass',
      custom_header_value: 'secret-1',
    })
    expect(screen.getByText(PAGESPEED_NOTE, { exact: false })).toBeInTheDocument()
  })

  it('shows a stored value only as set, and Clear removes it', async () => {
    const user = userEvent.setup()
    mutateAsync.mockResolvedValue(base)
    render(
      <CustomHeaderBlock
        app={{ ...base, custom_header_name: 'x-bypass', custom_header_set: true }}
      />,
    )
    expect(screen.getByLabelText('Header name')).toHaveValue('x-bypass')
    expect(screen.getByText('Set')).toBeInTheDocument()
    expect(screen.queryByDisplayValue(/secret/)).toBeNull()
    await user.click(screen.getByRole('button', { name: /Clear/ }))
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Clear' }))
    expect(mutateAsync).toHaveBeenCalledWith({ custom_header_name: '' })
  })

  it('shows why a name was refused', async () => {
    const user = userEvent.setup()
    refusal = { detail: 'Host can’t be set here' }
    render(<CustomHeaderBlock app={base} />)
    await user.type(screen.getByLabelText('Header name'), 'Host')
    await user.type(screen.getByLabelText('Value'), 'x')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('can’t be set')
  })
})
