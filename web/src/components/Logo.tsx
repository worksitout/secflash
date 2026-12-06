// Logo: the one logo tile of the app. It shows a company's logo (Simple Icons, CC0, from the table
// in lib/logos) unchanged in the brand's own colour; a near-black logo such as GitHub's is drawn in
// the text colour so it stays visible in dark mode. A name with no logo shows the Lucide icon of
// its `kind` in that kind's colour, and with no kind either the tile stays empty so rows line up.
// Logos never suggest the company endorses SecFlash.
// Uses: lib/logos, lib/kinds, simple-icons (type). Used by: the Integrations cards, the visitor
// data map, Inventory (tech stack, dependencies, third parties), Cloud, MCP clients, alert channels.
import type { SimpleIcon } from 'simple-icons'
import { KINDS, type KindName, TONE_TEXT, TONE_TILE } from '@/lib/kinds'
import { logoFor } from '@/lib/logos'
import { cn } from '@/lib/utils'

const SIZE = {
  sm: ['size-6 rounded-sm', 'size-3.5'],
  md: ['size-8 rounded-md', 'size-4'],
  lg: ['size-10 rounded-md', 'size-5'],
} as const

export function Logo({
  name,
  id,
  icon,
  kind,
  size = 'md',
  paper = false,
  fill = false,
  bare = false,
  className,
}: {
  /** The company or product; looked up in the logo table. */
  name?: string
  /** A second key tried first (the data map's tool id). */
  id?: string
  /** A logo already in hand (an integration's); `null` means it has none. */
  icon?: SimpleIcon | null
  /** What to show when there is no logo: this kind's icon and colour. */
  kind?: KindName
  size?: keyof typeof SIZE
  /** A white tile with the brand colour as it is (the data map). */
  paper?: boolean
  /** Cover the positioned parent instead of having a size of its own. */
  fill?: boolean
  /** No tile: only the glyph, sized by `className`, beside the name in a line of text (so it is
   *  hidden from screen readers, which read the name). */
  bare?: boolean
  className?: string
}) {
  const logo = icon === undefined ? logoFor(id, name) : icon
  const fallback = !logo && kind ? KINDS[kind] : null
  const [tile, glyph] = SIZE[size]
  if (bare) {
    const sized = cn('inline-block shrink-0', className ?? 'size-3.5')
    if (fallback)
      return <fallback.icon className={cn(sized, TONE_TEXT[fallback.tone])} aria-hidden />
    if (!logo) return null
    return (
      <svg aria-hidden viewBox="0 0 24 24" className={sized}>
        <path d={logo.path} fill={isNearBlack(logo.hex) ? 'currentColor' : `#${logo.hex}`} />
      </svg>
    )
  }
  return (
    <span
      data-testid="logo"
      className={cn(
        'inline-flex shrink-0 items-center justify-center',
        fill ? 'absolute inset-0 rounded-md' : tile,
        fallback ? TONE_TILE[fallback.tone] : logo && paper ? 'bg-paper' : 'bg-raised',
        !fill && !fallback && 'border border-line',
        className,
      )}
    >
      {logo && (
        <svg role="img" viewBox="0 0 24 24" className={glyph} aria-label={`${logo.title} logo`}>
          {/* The brand's own colour comes from the icon data, not from our tokens. */}
          <path
            d={logo.path}
            fill={!paper && isNearBlack(logo.hex) ? 'currentColor' : `#${logo.hex}`}
          />
        </svg>
      )}
      {fallback && <fallback.icon className={glyph} aria-hidden />}
    </span>
  )
}

/** Brand colours too dark to see on a dark tile. */
export function isNearBlack(hex: string): boolean {
  const n = parseInt(hex, 16)
  const [r, g, b] = [(n >> 16) & 255, (n >> 8) & 255, n & 255]
  return 0.2126 * r + 0.7152 * g + 0.0722 * b < 60
}
