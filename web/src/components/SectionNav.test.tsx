// Tests for SectionNav, a page's second sidebar: groups with their heading, the open entry marked
// with aria-current, the mark at each entry's edge (a count with what it counts and the severity
// dot, the ok mark, the couldn't-check mark, a plain 0), picking with a click or Enter, and the
// arrow keys, Home and End moving between entries.
// Uses: vitest, @testing-library/react, user-event, SectionNav. Used by: `pnpm test`.
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SectionLayout, SectionNav, type SectionGroup } from './SectionNav'

const GROUPS: SectionGroup[] = [
  {
    label: 'Repo setup',
    items: [
      {
        id: 'workflows',
        label: 'CI workflows',
        count: 3,
        countLabel: 'to fix',
        severity: 'critical',
      },
      { id: 'hosting', label: 'Hosting config', ok: true },
      { id: 'infra', label: 'Infrastructure files', unchecked: true },
    ],
  },
  {
    items: [
      { id: 'deps', label: 'Dependencies', count: 0 },
      { id: 'plain', label: 'Plain' },
    ],
  },
]

function show(active = 'workflows') {
  const onPick = vi.fn()
  render(
    <SectionLayout
      nav={<SectionNav label="Cloud" groups={GROUPS} active={active} onPick={onPick} />}
    >
      <p>Content</p>
    </SectionLayout>,
  )
  return onPick
}

const entry = (name: RegExp) => screen.getByRole('button', { name })

describe('SectionNav', () => {
  it('is a named nav with the groups’ headings and every entry, beside the content', () => {
    show()
    const nav = screen.getByRole('navigation', { name: 'Cloud' })
    expect(within(nav).getByText('Repo setup')).toBeInTheDocument()
    expect(within(nav).getAllByRole('button')).toHaveLength(5)
    expect(screen.getByText('Content')).toBeInTheDocument()
  })

  it('marks only the open entry as the current one', () => {
    show('hosting')
    expect(entry(/^Hosting config/)).toHaveAttribute('aria-current', 'page')
    expect(entry(/^CI workflows/)).not.toHaveAttribute('aria-current')
  })

  it('says what each entry holds at its edge, never by colour alone', () => {
    show()
    expect(entry(/^CI workflows/)).toHaveAccessibleName('CI workflows 3 to fix')
    expect(within(entry(/^CI workflows/)).getByTestId('severity-dot')).toBeInTheDocument()
    expect(entry(/^Hosting config/)).toHaveAccessibleName('Hosting config Nothing to fix')
    expect(entry(/^Infrastructure files/)).toHaveAccessibleName(
      'Infrastructure files Couldn’t check',
    )
    expect(entry(/^Dependencies/)).toHaveAccessibleName('Dependencies 0')
    expect(entry(/^Plain/)).toHaveAccessibleName('Plain')
  })

  it('picks an entry with a click or with Enter', async () => {
    const onPick = show()
    await userEvent.click(entry(/^Hosting config/))
    expect(onPick).toHaveBeenLastCalledWith('hosting')
    entry(/^Plain/).focus()
    await userEvent.keyboard('{Enter}')
    expect(onPick).toHaveBeenLastCalledWith('plain')
  })

  it('moves between entries with the arrow keys, Home and End, across groups', async () => {
    show()
    await userEvent.tab()
    expect(entry(/^CI workflows/)).toHaveFocus()
    await userEvent.keyboard('{ArrowDown}')
    expect(entry(/^Hosting config/)).toHaveFocus()
    await userEvent.keyboard('{End}')
    expect(entry(/^Plain/)).toHaveFocus()
    await userEvent.keyboard('{ArrowDown}')
    expect(entry(/^Plain/)).toHaveFocus()
    await userEvent.keyboard('{ArrowUp}')
    expect(entry(/^Dependencies/)).toHaveFocus()
    await userEvent.keyboard('{Home}')
    expect(entry(/^CI workflows/)).toHaveFocus()
    // Tab still walks through the entries one by one.
    await userEvent.tab()
    expect(entry(/^Hosting config/)).toHaveFocus()
  })
})
