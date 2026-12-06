// Tests for the Security page's Code section with code that doesn't come from GitHub: an app with
// an uploaded file shows what was uploaded, where a newer one goes, and its issues; an app with
// neither a repo nor a file is told how to link a repo; mobile build issues file under Code.
// Uses: vitest, @testing-library/react, CodeSection, securitySections. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import type { App, Finding } from '@/api/types'
import { CodeSection, hasCode } from './CodeSection'
import { sectionOf } from './securitySections'

vi.mock('@/components/IssueList', () => ({
  IssueList: ({ items, emptyText }: { items?: Finding[]; emptyText: string }) => (
    <div>{items?.length ? items.map((f) => <p key={f.id}>{f.title}</p>) : emptyText}</div>
  ),
}))

const app = (patch: Partial<App>) =>
  ({ id: 4, name: 'Shop', url: null, host: null, repo: null, upload_kind: null, ...patch }) as App
const debuggable = { id: 1, title: 'This build can be debugged' } as Finding

function show(a: App, items: Finding[] = []) {
  render(
    <MemoryRouter>
      <CodeSection app={a} items={items} loading={false} query={[]} search="" />
    </MemoryRouter>,
  )
}

describe('Code section', () => {
  it('shows an uploaded build, where a newer one goes, and its issues', () => {
    show(app({ upload_kind: 'apk' }), [debuggable])
    expect(screen.getByText('Android build')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Upload a newer file' })).toHaveAttribute(
      'href',
      '/apps/4/settings#uploads',
    )
    expect(screen.getByText('This build can be debugged')).toBeInTheDocument()
    expect(screen.queryByText(/No repo linked/)).toBeNull()
  })

  it('says so when the last uploaded file left nothing open', () => {
    show(app({ upload_kind: 'repo_zip', url: 'https://shop.example', host: 'shop.example' }))
    expect(screen.getByText('Uploaded zip')).toBeInTheDocument()
    expect(screen.getByText('No open issues from the last uploaded file.')).toBeInTheDocument()
  })

  it('asks for a repo when there is neither a repo nor a file', () => {
    show(app({}), [debuggable])
    expect(screen.getByText(/No repo linked/)).toBeInTheDocument()
    expect(screen.queryByText('This build can be debugged')).toBeNull()
    expect(hasCode(app({}))).toBe(false)
    expect(hasCode(app({ repo: 'owner/shop' }))).toBe(true)
  })

  it('files mobile build issues under Code', () => {
    expect(sectionOf({ code: 'SF-EXP-604', source: 'build_check' })).toBe('code')
    expect(sectionOf({ code: null, source: 'build_check' })).toBe('code')
  })
})
