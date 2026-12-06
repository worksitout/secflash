// Tests for the list footer's Rows picker: it starts on the list's own page size, offers 25, 50
// and 100 (plus the list's default when that is another number), remembers the pick for the whole
// app in localStorage, and keeps the footer on screen for a list long enough for it to matter;
// a list that never asked for the picker behaves as before. usePageSize gives the stored size, or
// the default when nothing (or nonsense) is stored.
// Uses: vitest, @testing-library/react, ListFooter, Pager, lib/pageSize. Used by: `pnpm test`.
import { render, renderHook, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { LoadMoreFooter } from '@/components/ListFooter'
import { Pager } from '@/components/Pager'
import { usePageSize } from '@/lib/pageSize'
import { optionTexts, pickOption } from '@/test/select'

beforeEach(() => localStorage.clear())

describe('usePageSize', () => {
  it('gives the list’s default until something is stored', () => {
    expect(renderHook(() => usePageSize(50)).result.current).toBe(50)
    localStorage.setItem('secflash.rows', '25')
    expect(renderHook(() => usePageSize(50)).result.current).toBe(25)
  })

  it('ignores nonsense and sizes no list endpoint is asked for', () => {
    for (const bad of ['abc', '0', '-5', '5000', '2.5']) {
      localStorage.setItem('secflash.rows', bad)
      expect(renderHook(() => usePageSize(50)).result.current).toBe(50)
    }
  })
})

describe('LoadMoreFooter', () => {
  it('offers Rows, starting on the list’s default, and remembers the pick', async () => {
    const user = userEvent.setup()
    render(<LoadMoreFooter rows={50} shown={50} total={120} more onMore={() => {}} />)
    const rows = screen.getByRole('combobox', { name: 'Rows' })
    expect(rows).toHaveTextContent('50')
    expect(await optionTexts(user, rows)).toEqual(['25', '50', '100'])
    await user.keyboard('{Escape}')
    await pickOption(user, rows, '25')
    expect(localStorage.getItem('secflash.rows')).toBe('25')
    expect(rows).toHaveTextContent('25')
    expect(screen.getByText('Showing 50 of 120')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Load more' })).toBeInTheDocument()
  })

  it('stays for a loaded list that a smaller page would split, and goes for a short one', () => {
    const { rerender, container } = render(
      <LoadMoreFooter rows={100} shown={60} total={60} more={false} onMore={() => {}} />,
    )
    expect(screen.getByRole('combobox', { name: 'Rows' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Load more' })).toBeNull()
    rerender(<LoadMoreFooter rows={100} shown={12} total={12} more={false} onMore={() => {}} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('without rows: no picker, and nothing once the list is whole', () => {
    const { rerender, container } = render(<LoadMoreFooter shown={60} more onMore={() => {}} />)
    expect(screen.queryByRole('combobox', { name: 'Rows' })).toBeNull()
    rerender(<LoadMoreFooter shown={60} more={false} onMore={() => {}} />)
    expect(container).toBeEmptyDOMElement()
  })
})

describe('Pager', () => {
  it('offers its own default beside 25, 50 and 100', async () => {
    const user = userEvent.setup()
    render(<Pager page={0} size={10} rows={10} total={34} onPage={() => {}} noun="open issues" />)
    expect(await optionTexts(user, screen.getByRole('combobox', { name: 'Rows' }))).toEqual([
      '10',
      '25',
      '50',
      '100',
    ])
  })

  it('stays when one page holds everything but a smaller page would not', () => {
    const { rerender, container } = render(
      <Pager page={0} size={50} rows={10} total={34} onPage={() => {}} noun="open issues" />,
    )
    expect(screen.getByText('1–34 of 34')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Next 50 open issues' })).toBeDisabled()
    rerender(<Pager page={0} size={50} rows={10} total={8} onPage={() => {}} noun="open issues" />)
    expect(container).toBeEmptyDOMElement()
  })
})
