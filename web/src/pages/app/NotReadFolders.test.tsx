// Tests for the folders-not-read line: nothing when empty, the count line, and the opened list with
// the one fix, each folder and its packages as name and range, dev marked.
// Uses: vitest, @testing-library/react, NotReadFolders. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { NotReadFolders } from './NotReadFolders'

const folders = [
  {
    folder: 'services/mailer',
    packages: [
      { name: 'nodemailer', wanted: '^6.9.0', dev: false },
      { name: 'typescript', wanted: '~5.4.0', dev: true },
    ],
    packages_total: 2,
  },
  { folder: 'tools', packages: [], packages_total: 0 },
]

describe('NotReadFolders', () => {
  it('shows nothing when every folder was read', () => {
    const { container } = render(<NotReadFolders folders={[]} />)
    expect(container).toBeEmptyDOMElement()
    const old = render(<NotReadFolders folders={undefined} />)
    expect(old.container).toBeEmptyDOMElement()
  })

  it('is one line that opens to the folders, their packages and the fix', async () => {
    render(<NotReadFolders folders={folders} />)
    const line = screen.getByRole('button', { name: '2 folders not read: no lockfile' })
    expect(line).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByText('services/mailer')).toBeNull()
    await userEvent.click(line)
    expect(line).toHaveAttribute('aria-expanded', 'true')
    expect(
      screen.getByText('Run npm install in the folder and commit the lockfile it writes.'),
    ).toBeVisible()
    expect(screen.getByText('services/mailer')).toBeVisible()
    expect(screen.getByText('nodemailer ^6.9.0')).toBeVisible()
    expect(screen.getByText('typescript ~5.4.0 dev')).toBeVisible()
    expect(screen.getByText('tools')).toBeVisible()
  })

  it('says one folder in the singular and how many packages were cut', async () => {
    const cut = [
      { folder: 'a', packages: [{ name: 'x', wanted: '1', dev: false }], packages_total: 130 },
    ]
    render(<NotReadFolders folders={cut} />)
    await userEvent.click(screen.getByRole('button', { name: '1 folder not read: no lockfile' }))
    expect(screen.getByText('and 129 more')).toBeVisible()
  })
})
