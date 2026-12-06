// A password field with a show/hide eye, styled like Input. The toggle is skipped by Tab so it
// doesn't sit between the field and the submit button. `what` names the secret for the eye's
// label ("Show token").
// Uses: ui/input, lucide-react. Used by: LoginPage, GithubKeyStep.
import { Eye, EyeOff } from 'lucide-react'
import { type ComponentProps, useState } from 'react'
import { Input } from './input'
import { cn } from '@/lib/utils'

export function PasswordInput({
  className,
  what = 'password',
  ...props
}: ComponentProps<'input'> & { what?: string }) {
  const [show, setShow] = useState(false)
  return (
    <div className="relative">
      <Input type={show ? 'text' : 'password'} className={cn('pr-10', className)} {...props} />
      <button
        type="button"
        tabIndex={-1}
        onClick={() => setShow((s) => !s)}
        aria-label={show ? `Hide ${what}` : `Show ${what}`}
        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-muted hover:text-fg"
      >
        {show ? <EyeOff className="size-4" aria-hidden /> : <Eye className="size-4" aria-hidden />}
      </button>
    </div>
  )
}
