// What every report PDF shares: the page rules (margins, and on every page a footer line at the
// left and "Page 2 of 5" at the right, set in the product's fonts through CSS page-margin boxes)
// and the header on the first page with the admin's logo and name, or SecFlash's own wordmark.
// The page rules live in a <style> here, not in the app's stylesheet, so the browser's own Print
// of a report keeps its margins. Colours and fonts are read from the design tokens.
// Uses: src/api/render (PdfBrand). Used by: pages/render (RenderPage, CustomerReport).
import type { ReactNode } from 'react'
import type { PdfBrand } from '@/api/render'

/** A CSS string: every character that could end it or start an escape is written as a code. */
export function cssString(text: string): string {
  const safe = [...text]
    .map((ch) => (/[\w .,:()·-]/.test(ch) ? ch : `\\${ch.codePointAt(0)?.toString(16)} `))
    .join('')
  return `"${safe}"`
}

const token = (name: string) =>
  getComputedStyle(document.documentElement).getPropertyValue(name).trim()

/** The @page rule: margins that leave room for the footer, which sits in the bottom margin. */
export function pageRule(footer: string): string {
  const font = token('--font-body')
  const color = token('--muted')
  const text = [
    'font-size: 8pt',
    font && `font-family: ${font}`,
    color && `color: ${color}`,
    'vertical-align: top',
    'padding-top: 4mm',
  ]
    .filter(Boolean)
    .join('; ')
  return `@page {
  margin: 15mm 14mm 18mm;
  @bottom-left { content: ${cssString(footer)}; ${text}; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); ${text}; }
}`
}

/** The admin's logo and name, or SecFlash's wordmark when neither is set. */
export function Brand({ brand }: { brand: PdfBrand }) {
  if (!brand.logo && !brand.name)
    return (
      <div className="flex items-center gap-2.5">
        <span className="flex size-8 items-center justify-center rounded-md bg-brand font-heading font-extrabold text-brand-ink">
          S
        </span>
        <span className="font-heading text-lg font-extrabold">SecFlash</span>
      </div>
    )
  return (
    <div className="flex items-center gap-3">
      {brand.logo && <img src={brand.logo} alt="" className="max-h-10 max-w-[200px]" />}
      {brand.name && <span className="font-heading text-lg font-extrabold">{brand.name}</span>}
    </div>
  )
}

export function PdfFrame({
  brand,
  kind,
  footer,
  children,
}: {
  brand: PdfBrand
  /** The quiet words at the right of the header (the date, what the document is). */
  kind: string
  /** The line at the bottom left of every page (report id, site, date). */
  footer: string
  children: ReactNode
}) {
  return (
    <div className="bg-paper text-fg" data-pdf>
      <style>{pageRule(footer)}</style>
      <header className="mb-8 flex items-center justify-between gap-6 border-b border-line pb-4">
        <Brand brand={brand} />
        <span className="text-[0.8125rem] text-muted">{kind}</span>
      </header>
      {children}
    </div>
  )
}
