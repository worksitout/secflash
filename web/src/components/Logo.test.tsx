// Tests for Logo: near-black brand colours (GitHub) use the text colour so they stay visible in
// dark mode; others keep their own colour; no logo leaves the tile empty.
// Uses: vitest, @testing-library/react, Logo, simple-icons. Used by: `pnpm test`.
import { render, screen } from '@testing-library/react'
import { siGithub, siTelegram } from 'simple-icons'
import { Logo, isNearBlack } from './Logo'

describe('Logo', () => {
  it('draws near-black logos in the text colour', () => {
    expect(isNearBlack(siGithub.hex)).toBe(true)
    expect(isNearBlack(siTelegram.hex)).toBe(false)
    const { container } = render(<Logo icon={siGithub} />)
    expect(container.querySelector('path')).toHaveAttribute('fill', 'currentColor')
  })

  it('keeps an empty tile when there is no logo', () => {
    render(<Logo icon={null} />)
    expect(screen.getByTestId('logo')).toBeEmptyDOMElement()
  })
})
