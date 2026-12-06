// Tests for Change address: the pop-up names the new origin the custom header goes to, sends the
// address with the remove-header choice, and shows the API's refusal (the SSRF guard's words).
// Uses: vitest, @testing-library/react, ChangeAddressDialog (hooks mocked). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { App } from '@/api/types'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { ChangeAddressForm, originOf } from './ChangeAddressDialog'

const mutate = vi.fn()
vi.mock('@/api/hooks-apps', () => ({
  useChangeAddress: () => ({ mutate, isPending: false }),
}))

const app = {
  id: 3,
  name: 'Shop',
  url: 'https://old.example',
  custom_header_name: 'x-bypass',
  custom_header_set: true,
} as unknown as App

function show(a: App = app) {
  render(
    <Dialog open>
      <DialogContent>
        <ChangeAddressForm app={a} onDone={() => undefined} />
      </DialogContent>
    </Dialog>,
  )
}

beforeEach(() => mutate.mockReset())

describe('ChangeAddressForm', () => {
  it('says the header now goes to the new origin and sends the choice', async () => {
    const user = userEvent.setup()
    show()
    await user.type(screen.getByLabelText('New address'), 'new.example:8443/x')
    expect(screen.getByText('https://new.example:8443')).toBeInTheDocument()
    await user.click(screen.getByLabelText('Remove the header instead'))
    await user.click(screen.getByRole('button', { name: 'Change address' }))
    expect(mutate.mock.calls[0][0]).toEqual({
      url: 'new.example:8443/x',
      remove_custom_header: true,
    })
  })

  it('has no header part without a header, and shows a refusal', async () => {
    const user = userEvent.setup()
    mutate.mockImplementation((...args: unknown[]) => {
      const opts = args[1] as { onError: (e: unknown) => void } | undefined
      opts?.onError({ detail: "can't use this address: address 10.0.0.5 is not a public address" })
    })
    show({ ...app, custom_header_name: null, custom_header_set: false } as unknown as App)
    expect(screen.queryByText(/custom request header/)).toBeNull()
    await user.type(screen.getByLabelText('New address'), 'http://10.0.0.5')
    await user.click(screen.getByRole('button', { name: 'Change address' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('not a public address')
  })

  it('reads an origin from what was typed', () => {
    expect(originOf('Example.com/a')).toBe('https://example.com')
    expect(originOf('http://x.example:80')).toBe('http://x.example')
    expect(originOf('')).toBe('')
  })
})
