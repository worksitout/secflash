// Tests for App settings → Previews and the preview helpers: patterns save as a list with the
// days and show the API's refusal, the app's previews are listed with their expiry tag, New
// preview sends the address and days, Keep 7 more days shows only for admins and the maker, a
// preview's own settings say whose preview it is, and the Apps list puts previews under their app.
// Uses: vitest, @testing-library/react, PreviewsBlock, lib/previews, AppAccordion (groupPreviews).
// Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import type { App } from '@/api/types'
import { groupPreviews } from '@/components/AppAccordion'
import { expiresIn, mayKeep, patternList, previewTag } from '@/lib/previews'
import { PreviewListBlock, PreviewOfBlock, PreviewPatternsBlock } from './PreviewsBlock'

const update = vi.fn()
const create = vi.fn()
let me = { id: 1, is_admin: true }
let apps: App[] = []
vi.mock('@/api/hooks', () => ({
  useUpdateApp: () => ({ mutate: update, isPending: false }),
  useApps: () => ({ data: apps }),
  useMe: () => ({ data: me }),
}))
vi.mock('@/api/hooks-apps', () => ({
  useCreatePreview: () => ({ mutate: create, isPending: false }),
  useKeepPreview: () => ({ mutate: vi.fn(), isPending: false }),
}))

const inDays = (d: number) => new Date(Date.now() + d * 86_400_000 + 60_000).toISOString()
const parent = {
  id: 4,
  name: 'Shop',
  url: 'https://shop.example',
  parent_id: null,
  preview_patterns: ['shop-*.vercel.app'],
  preview_days: 7,
} as unknown as App
const preview = {
  id: 9,
  name: 'shop-pr-1.vercel.app',
  url: 'https://shop-pr-1.vercel.app',
  parent_id: 4,
  status: 'active',
  created_by: 2,
  expires_at: inDays(5),
} as unknown as App

function show(node: React.ReactNode) {
  return render(<MemoryRouter>{node}</MemoryRouter>)
}

beforeEach(() => {
  update.mockReset()
  create.mockReset()
  me = { id: 1, is_admin: true }
  apps = [parent, preview]
})

describe('preview helpers', () => {
  it('says when a preview expires', () => {
    const now = new Date('2026-10-23T12:00:00Z')
    expect(expiresIn('2026-10-28T13:00:00Z', now)).toBe('expires in 5 days')
    expect(expiresIn('2026-10-24T13:00:00Z', now)).toBe('expires tomorrow')
    expect(expiresIn('2026-10-23T18:00:00Z', now)).toBe('expires today')
    expect(expiresIn('2026-10-22T12:00:00Z', now)).toBe('expired')
    expect(previewTag({ expires_at: '2026-10-28T13:00:00Z' }, now)).toBe(
      'Preview · expires in 5 days',
    )
  })

  it('splits the patterns box and knows who may keep a preview', () => {
    expect(patternList(' a-*.b.com\n\n pr-*.c.com, d.com ')).toEqual([
      'a-*.b.com',
      'pr-*.c.com',
      'd.com',
    ])
    expect(mayKeep({ created_by: 2 }, { id: 2, is_admin: false })).toBe(true)
    expect(mayKeep({ created_by: 2 }, { id: 3, is_admin: false })).toBe(false)
    expect(mayKeep({ created_by: null }, { id: 3, is_admin: true })).toBe(true)
  })

  it('puts previews under their app in the Apps list', () => {
    const other = { id: 5, parent_id: null } as unknown as App
    const lone = { id: 11, parent_id: 99 } as unknown as App
    const { top, previews } = groupPreviews([parent, preview, other, lone])
    expect(top.map((a) => a.id)).toEqual([4, 5, 11])
    expect(previews.get(4)?.map((a) => a.id)).toEqual([9])
  })
})

describe('Previews block', () => {
  it('saves the patterns as a list with the days', async () => {
    const user = userEvent.setup()
    show(<PreviewPatternsBlock app={parent} />)
    const box = screen.getByLabelText('Patterns')
    expect(box).toHaveValue('shop-*.vercel.app')
    await user.type(box, '\npr-*.staging.shop.example')
    await user.clear(screen.getByLabelText('A preview lives'))
    await user.type(screen.getByLabelText('A preview lives'), '3')
    await user.click(screen.getByRole('button', { name: 'Save' }))
    expect(update).toHaveBeenCalledWith(
      { preview_patterns: ['shop-*.vercel.app', 'pr-*.staging.shop.example'], preview_days: 3 },
      expect.anything(),
    )
    const opts = update.mock.calls[0][1] as { onError: (e: Error) => void }
    opts.onError({ detail: "'*.vercel.app': * needs a fixed part" } as unknown as Error)
    expect(await screen.findByRole('alert')).toHaveTextContent('needs a fixed part')
  })

  it('lists the previews and makes a new one', async () => {
    const user = userEvent.setup()
    show(<PreviewListBlock app={parent} />)
    expect(screen.getByRole('link', { name: 'https://shop-pr-1.vercel.app' })).toHaveAttribute(
      'href',
      '/apps/9/overview',
    )
    expect(screen.getByText('Preview · expires in 5 days')).toBeInTheDocument()
    // An admin may keep anyone's preview.
    expect(screen.getByRole('button', { name: /Keep 7 more days/ })).toBeInTheDocument()
    await user.type(screen.getByLabelText('New preview address'), 'https://shop-pr-2.vercel.app')
    await user.type(screen.getByLabelText('Days'), '2')
    await user.click(screen.getByRole('button', { name: /New preview/ }))
    expect(create).toHaveBeenCalledWith(
      { url: 'https://shop-pr-2.vercel.app', days: 2 },
      expect.anything(),
    )
  })

  it('shows Keep only to the maker among members', () => {
    me = { id: 3, is_admin: false }
    const { unmount } = show(<PreviewListBlock app={parent} />)
    expect(screen.queryByRole('button', { name: /Keep 7 more days/ })).toBeNull()
    unmount()
    me = { id: 2, is_admin: false }
    show(<PreviewListBlock app={parent} />)
    expect(screen.getByRole('button', { name: /Keep 7 more days/ })).toBeInTheDocument()
  })

  it('says whose preview a preview is', () => {
    show(<PreviewOfBlock app={preview} />)
    expect(screen.getByRole('link', { name: 'Shop' })).toHaveAttribute('href', '/apps/4/overview')
    expect(screen.getByText(/expires in 5 days/)).toBeInTheDocument()
  })
})
