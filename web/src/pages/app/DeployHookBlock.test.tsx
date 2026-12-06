// Tests for the deploy hook block: making an address shows it once with Copy, a set hook can be
// replaced or removed. Uses: vitest, @testing-library/react, DeployHookBlock. Used by: `pnpm test`.
import { fireEvent, render, screen } from '@testing-library/react'
import type { App } from '@/api/types'
import { DeployHookBlock } from './DeployHookBlock'

let isSet = false
const make = vi.fn()
const revoke = vi.fn()

vi.mock('@/api/hooks-deploy', () => ({
  useDeployHook: () => ({ data: { set: isSet } }),
  useMakeDeployHook: () => ({ mutate: make, isPending: false }),
  useRevokeDeployHook: () => ({ mutate: revoke, isPending: false }),
}))

const app = { id: 3 } as App

describe('Deploy hook block', () => {
  it('makes an address and shows it once', () => {
    isSet = false
    make.mockImplementation((_: unknown, o: { onSuccess: (r: { url: string }) => void }) =>
      o.onSuccess({ url: 'https://x/api/hooks/deploy/3/token' }),
    )
    render(<DeployHookBlock app={app} />)
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Make an address' }))
    expect(screen.getByLabelText('Deploy hook address')).toHaveTextContent('/deploy/3/token')
    expect(screen.getByRole('button', { name: 'Copy' })).toBeInTheDocument()
  })

  it('offers a new address and Remove once one is set', () => {
    isSet = true
    render(<DeployHookBlock app={app} />)
    expect(screen.getByRole('button', { name: 'Make a new address' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }))
    expect(revoke).toHaveBeenCalled()
  })
})
