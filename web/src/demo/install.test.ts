// Tests for the demo's start-up: API requests get the fake answer, and links that would leave the
// demo for a server (exports, the made-up GitHub repos) stop with a plain message.
// Uses: vitest, demo/install, sonner. Used by: `pnpm test`.
import { toast } from 'sonner'
import { DEMO_REFUSAL } from './answer'
import { blockServerLinks, installDemo } from './install'

vi.mock('sonner', () => ({ toast: { info: vi.fn() } }))

function click(href: string) {
  const link = document.createElement('a')
  link.setAttribute('href', href)
  document.body.append(link)
  const event = new MouseEvent('click', { bubbles: true, cancelable: true })
  link.dispatchEvent(event)
  link.remove()
  return event
}

describe('demo start-up', () => {
  beforeAll(() => blockServerLinks())
  beforeEach(() => vi.mocked(toast.info).mockClear())

  it('stops a link to the API and says why', () => {
    expect(click('/api/reports/1/export?format=pdf').defaultPrevented).toBe(true)
    expect(toast.info).toHaveBeenCalledWith(DEMO_REFUSAL)
  })

  it('stops a link to the made-up GitHub repos', () => {
    expect(click('https://github.com/harborgoods-example/shop').defaultPrevented).toBe(true)
  })

  it('leaves other links alone', () => {
    const event = click('/monitoring')
    expect(event.defaultPrevented).toBe(false)
    expect(toast.info).not.toHaveBeenCalled()
  })

  it('answers API requests without the network', async () => {
    const real = vi.fn()
    vi.stubGlobal('fetch', real)
    installDemo()
    const res = await window.fetch(new URL('/api/health', window.location.origin))
    vi.unstubAllGlobals()
    expect(res.ok).toBe(true)
    expect(real).not.toHaveBeenCalled()
  })
})
