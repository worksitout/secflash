// Tests for AppAddress: a website app shows its address; a repo-only app (url null) its repo, never
// an empty line; an app made from an uploaded file says what was uploaded; appLabel falls back
// from host to repo to name.
// Uses: vitest, @testing-library/react, AppAddress. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { AppAddress, appLabel, isRepoOnly, isUploadOnly } from '@/components/AppAddress'

const site = { url: 'https://shop.example', host: 'shop.example', repo: 'owner/shop', name: 'Shop' }
const repoOnly = { url: null, host: null, repo: 'owner/postboard', name: 'postboard' }

describe('AppAddress', () => {
  it('shows the address of a website app', () => {
    render(<AppAddress app={site} />)
    expect(screen.getByText('https://shop.example')).toBeInTheDocument()
    expect(screen.queryByText('owner/shop')).toBeNull()
  })

  it('shows the repo instead of an address for a repo-only app', () => {
    render(<AppAddress app={repoOnly} />)
    expect(screen.getByText('owner/postboard')).toBeInTheDocument()
    expect(isRepoOnly(repoOnly)).toBe(true)
    expect(isRepoOnly(site)).toBe(false)
  })

  it('says what was uploaded for an app made from a file', () => {
    const zip = { url: null, host: null, repo: null, name: 'Shop', upload_kind: 'repo_zip' }
    const { unmount } = render(<AppAddress app={zip} />)
    expect(screen.getByText('Uploaded zip')).toBeInTheDocument()
    expect(isUploadOnly(zip)).toBe(true)
    unmount()
    render(<AppAddress app={{ ...zip, upload_kind: 'apk' }} />)
    expect(screen.getByText('Android build')).toBeInTheDocument()
    // A GitHub repo wins: the code comes from there, whatever was uploaded once.
    expect(isUploadOnly({ ...repoOnly })).toBe(false)
    expect(isUploadOnly(site)).toBe(false)
  })

  it('still shows the repo of a GitHub app that also had a build uploaded', () => {
    render(<AppAddress app={{ ...repoOnly, upload_kind: 'apk' }} />)
    expect(screen.getByText('owner/postboard')).toBeInTheDocument()
  })

  it('names an app by host, then repo, then name', () => {
    expect(appLabel(site)).toBe('shop.example')
    expect(appLabel(repoOnly)).toBe('owner/postboard')
    expect(appLabel({ url: null, host: null, repo: null, name: 'Bare' })).toBe('Bare')
  })
})
