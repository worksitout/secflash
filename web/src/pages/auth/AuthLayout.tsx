// AuthLayout: the plain screen around setup, login and invite pages (no sidebar): the SecFlash logo
// centred on top, the card under it, and the page title in the browser tab. A logged-in page (the
// MCP consent screen) passes `back`, its way back to the dashboard.
// Uses: lucide-react, react-router, ui/card. Used by: SetupPage, InvitePage, LoginPage,
// ProviderCode, McpAuthorizePage (wide, back), DevicePage (back).
import { ArrowLeft } from 'lucide-react'
import { type ReactNode, useEffect } from 'react'
import { Link } from 'react-router'
import { Card } from '@/components/ui/card'

export function AuthLayout({
  title,
  intro,
  children,
  wide = false,
  back = false,
}: {
  title: string
  intro?: string
  children: ReactNode
  /** Room for a two-column form (the MCP consent page's tool list). */
  wide?: boolean
  /** Shows "Back to dashboard": only for a page behind the login. */
  back?: boolean
}) {
  useEffect(() => {
    const before = document.title
    document.title = `${title} · SecFlash`
    return () => {
      document.title = before
    }
  }, [title])

  const brand = `${import.meta.env.BASE_URL}brand/`
  return (
    <div className="flex min-h-full items-center justify-center bg-page px-4 py-12">
      <div className={wide ? 'w-full max-w-2xl' : 'w-full max-w-md'}>
        <div className="mb-8 flex justify-center">
          <img
            alt="SecFlash"
            src={`${brand}secflash-logo-light.svg`}
            className="logo-on-light h-11 w-auto"
          />
          <img
            alt="SecFlash"
            src={`${brand}secflash-logo-dark-yellowshield.svg`}
            className="logo-on-dark h-11 w-auto"
          />
        </div>
        {back && (
          <Link
            to="/"
            className="mb-3 inline-flex items-center gap-2 text-sm font-medium text-muted no-underline hover:text-fg"
          >
            <ArrowLeft className="size-4 shrink-0" aria-hidden />
            Back to dashboard
          </Link>
        )}
        <Card className="p-8">
          <h1 className="text-2xl">{title}</h1>
          {intro && <p className="mt-1.5 mb-6 text-sm text-muted">{intro}</p>}
          {!intro && <div className="mb-6" />}
          {children}
        </Card>
      </div>
    </div>
  )
}

/** A form error, read out when it appears. */
export function FormError({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="text-sm text-critical">
      {children}
    </p>
  )
}
