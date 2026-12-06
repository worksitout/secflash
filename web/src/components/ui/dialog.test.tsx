// Tests for the shared Dialog: the corner X is a labelled, clickable button that closes the pop-up;
// a long title keeps clear of it; `hideClose` leaves it out so a header row can place
// DialogCloseButton itself, and that one closes too.
// Uses: vitest, @testing-library/react, ui/dialog. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { Dialog, DialogCloseButton, DialogContent, DialogTitle } from './dialog'

describe('Dialog close button', () => {
  it('the corner X is clickable and closes the pop-up', async () => {
    const onOpenChange = vi.fn()
    render(
      <Dialog open onOpenChange={onOpenChange}>
        <DialogContent aria-describedby={undefined}>
          <DialogTitle>A very long title that could otherwise run under the close button</DialogTitle>
        </DialogContent>
      </Dialog>,
    )
    const close = screen.getByRole('button', { name: 'Close' })
    expect(close).not.toHaveStyle({ pointerEvents: 'none' })
    expect(close.className).toMatch(/z-10/) // above the content, never under it
    // The title keeps room on the right for the X.
    expect(screen.getByRole('heading').className).toMatch(/pr-8/)
    await userEvent.click(close)
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })

  it('hideClose leaves the corner X out; the header row places its own, which closes', async () => {
    const onOpenChange = vi.fn()
    render(
      <Dialog open onOpenChange={onOpenChange}>
        <DialogContent hideClose aria-describedby={undefined}>
          <header data-testid="row" className="flex">
            <DialogTitle>Title</DialogTitle>
            <DialogCloseButton />
          </header>
        </DialogContent>
      </Dialog>,
    )
    const closes = screen.getAllByRole('button', { name: 'Close' })
    expect(closes).toHaveLength(1)
    expect(screen.getByTestId('row')).toContainElement(closes[0])
    expect(closes[0].className).not.toMatch(/absolute/)
    await userEvent.click(closes[0])
    expect(onOpenChange).toHaveBeenCalledWith(false)
  })
})
