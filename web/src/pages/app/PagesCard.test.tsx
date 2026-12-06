// Tests for PagesCard: saved pages start ticked, found pages are added unticked with their
// source, ticking and typing a path both feed the save, and other sites' URLs are refused.
// Uses: vitest, @testing-library/react. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { App } from '@/api/types'
import { PagesCard, toPath } from './PagesCard'

const update = { mutate: vi.fn(), isPending: false }
const discover = {
  mutate: vi.fn(),
  isPending: false,
  isSuccess: true,
  data: {
    paths: ['/', '/about', '/shop'],
    pages: [
      { path: '/', source: 'sitemap' },
      { path: '/about', source: 'links' },
      { path: '/shop', source: 'sitemap' },
    ],
  },
}
vi.mock('@/api/hooks', () => ({
  useUpdateApp: () => update,
  useDiscover: () => discover,
}))

const app = {
  id: 1,
  url: 'https://shop.example',
  pages: [{ id: 1, url: 'https://shop.example/', label: 'Home' }],
} as unknown as App

describe('PagesCard', () => {
  it('ticks saved pages, lists found ones and saves the picked full URLs', async () => {
    const user = userEvent.setup()
    render(<PagesCard app={app} />)
    expect(screen.getByLabelText('/')).toBeChecked()
    expect(screen.getByLabelText('/about')).not.toBeChecked()
    expect(screen.getByText('linked')).toBeInTheDocument()
    await user.click(screen.getByLabelText('/shop'))
    await user.type(screen.getByLabelText('Add a page'), 'pricing{Enter}')
    expect(screen.getByLabelText('/pricing')).toBeChecked()
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(update.mutate).toHaveBeenCalledWith(
      {
        key_pages: [
          'https://shop.example/',
          'https://shop.example/shop',
          'https://shop.example/pricing',
        ],
      },
      expect.anything(),
    )
  })

  it('turns typed URLs into paths and refuses other sites', () => {
    expect(toPath('https://shop.example', 'https://shop.example/a?b=1')).toBe('/a?b=1')
    expect(toPath('https://shop.example', 'https://shop.example')).toBe('/')
    expect(toPath('https://shop.example', 'https://shop.example.evil/x')).toBeNull()
    expect(toPath('https://shop.example', 'blog')).toBe('/blog')
  })
})
