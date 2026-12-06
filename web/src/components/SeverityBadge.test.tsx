// Tests for SeverityBadge: it always shows the word next to the dot, with the right colour class.
// And PossibleBadge: shown only for findings flagged possible. ExposureBadge: Dev only or Also on
// the live site, from a repo package hole's evidence. The issue-row tags (and IssueLine's RowTag)
// use the stronger tag line and words.
// Uses: vitest, @testing-library/react, SeverityBadge, IssueLine (RowTag). Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { RowTag } from './IssueLine'
import {
  codeUseOf,
  ExposureBadge,
  exposureOf,
  isPossible,
  PossibleBadge,
  SeverityBadge,
} from './SeverityBadge'

describe('SeverityBadge', () => {
  it.each([
    ['critical', 'Critical', 'bg-critical'],
    ['medium', 'Medium', 'bg-medium'],
    ['info', 'Info', 'bg-info'],
    ['ok', 'OK', 'bg-ok'],
  ])('shows the %s word and dot', (severity, word, cls) => {
    render(<SeverityBadge severity={severity} />)
    expect(screen.getByText(word)).toBeInTheDocument()
    expect(screen.getByTestId('severity-dot')).toHaveClass(cls)
  })

  it('falls back to info for an unknown severity', () => {
    render(<SeverityBadge severity="weird" />)
    expect(screen.getByText('Info')).toBeInTheDocument()
  })
})

describe('PossibleBadge', () => {
  it('marks only findings the scanner flagged as possible', () => {
    expect(isPossible({ possible: true })).toBe(true)
    expect(isPossible({ possible: 'yes' })).toBe(false)
    expect(isPossible({})).toBe(false)
    expect(isPossible(undefined)).toBe(false)
    render(<PossibleBadge />)
    expect(screen.getByText('Possible')).toHaveAttribute('title', expect.stringContaining('isn'))
  })
})

describe('ExposureBadge', () => {
  it('says Dev only or Also on the live site, the live site winning', () => {
    expect(exposureOf({ dev_only: true })).toBe('Dev only')
    expect(exposureOf({ dev_only: true, on_live_site: true })).toBe('Also on the live site')
    expect(exposureOf({ dev_only: 'true' })).toBeNull()
    expect(exposureOf(undefined)).toBeNull()
  })

  it('renders nothing for other findings', () => {
    const { container } = render(<ExposureBadge evidence={{ package: 'lodash' }} />)
    expect(container).toBeEmptyDOMElement()
    render(<ExposureBadge evidence={{ dev_only: true }} />)
    expect(screen.getByText('Dev only')).toBeInTheDocument()
  })

  it('says whether your code imports the package', () => {
    const used = { code_use: 'imported', imported_files: 3, imported_in: ['a.ts', 'b.ts'] }
    expect(codeUseOf(used)?.label).toBe('Imported in 3 files')
    expect(codeUseOf(used)?.title).toContain('a.ts, b.ts')
    expect(codeUseOf({ code_use: 'imported', imported_files: 1 })?.label).toBe('Imported in 1 file')
    expect(codeUseOf({ code_use: 'none' })?.label).toBe('Not imported by your code')
    expect(codeUseOf({ code_use: 'none', indirect: true })?.label).toBe(
      'Only through another package',
    )
    expect(codeUseOf({ code_use: 'build' })?.label).toBe('Only the build uses it')
    expect(codeUseOf({ code_use: 'unknown' })).toBeNull()
    expect(codeUseOf({ package: 'lodash' })).toBeNull()
  })

  it('shows the import answer next to Dev only', () => {
    render(<ExposureBadge evidence={{ dev_only: true, code_use: 'none' }} />)
    expect(screen.getByText('Dev only')).toBeInTheDocument()
    expect(screen.getByText('Not imported by your code')).toBeInTheDocument()
  })
})

describe('Issue-row tags', () => {
  it('use the stronger tag line and words, in the same shape', () => {
    render(
      <>
        <ExposureBadge evidence={{ on_live_site: true, code_use: 'imported' }} />
        <PossibleBadge />
        <RowTag>New</RowTag>
      </>,
    )
    for (const word of ['Also on the live site', 'Imported in 1 file', 'Possible', 'New']) {
      const tag = screen.getByText(word)
      expect(tag, word).toHaveClass('border-tag-line', 'text-tag-text')
      expect(tag, word).not.toHaveClass('border-line', 'text-muted')
    }
    expect(screen.getByText('Also on the live site')).toHaveClass('rounded-full')
    expect(screen.getByText('New')).toHaveClass('rounded-sm')
  })
})
