// Tests for the "How it works" disclosure: closed by default with aria-expanded, the button toggles
// it, the closed text stays in the page (hidden="until-found", so find-in-page reaches it and
// opens it), and App settings keeps every fact of a long hint behind it.
// Uses: vitest, @testing-library/react, HowItWorks, settingsLayout. Used by: `pnpm test`.
import { fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SettingsBlock } from '@/pages/app/settingsLayout'
import { HowItWorks } from './HowItWorks'

describe('HowItWorks', () => {
  it('starts closed and toggles with its button', async () => {
    const user = userEvent.setup()
    render(<HowItWorks>Exclude always wins over Include.</HowItWorks>)
    const toggle = screen.getByRole('button', { name: 'How it works' })
    const text = screen.getByText('Exclude always wins over Include.')
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(toggle).toHaveAttribute('aria-controls', text.id)
    // Closed but still in the page, for find-in-page.
    expect(text).toHaveAttribute('hidden', 'until-found')
    expect(text).not.toBeVisible()
    await user.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    expect(text).not.toHaveAttribute('hidden')
    expect(text).toBeVisible()
    await user.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(text).not.toBeVisible()
  })

  it('opens when the browser finds text inside it', () => {
    render(<HowItWorks>A .secflashignore file adds to the excludes.</HowItWorks>)
    const text = screen.getByText(/secflashignore/)
    fireEvent(text, new Event('beforematch'))
    expect(screen.getByRole('button', { name: 'How it works' })).toHaveAttribute(
      'aria-expanded',
      'true',
    )
    expect(text).toBeVisible()
  })

  it('in a settings block: one short line shown, the full help behind the disclosure', () => {
    render(
      <SettingsBlock
        title="Website scan scope"
        hint="Which paths the checks may touch."
        more={<p>Checks for leaked files such as /.env always run.</p>}
      >
        <span />
      </SettingsBlock>,
    )
    expect(screen.getByText('Which paths the checks may touch.')).toBeVisible()
    expect(screen.getByText(/leaked files such as \/.env always run/)).not.toBeVisible()
    expect(screen.getByText(/leaked files such as \/.env always run/)).toBeInTheDocument()
  })
})
