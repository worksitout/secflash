// DigestOptInCard (Settings → Account): your own opt-in to the weekly digest email, sent to your
// account's address when an admin has the digest on with email as a channel. Says plainly when
// the digest is off or no mail server is set up, so opting in never looks like it does more.
// Uses: hooks-digest, ui/*, lib/utils. Used by: AccountTab.
import { toast } from 'sonner'
import { useMyDigest, useSaveMyDigest } from '@/api/hooks-digest'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { errorText } from '@/lib/utils'

export function DigestOptInCard() {
  const q = useMyDigest()
  const save = useSaveMyDigest()
  if (!q.data) return null
  const d = q.data
  let note = `It goes to ${d.email}: ${d.schedule}.`
  if (!d.email_on)
    note = 'An admin hasn’t turned on the digest email yet; your choice is kept for when they do.'
  else if (!d.mail_ready)
    note = 'No mail server is set up yet (Integrations), so nothing is sent.'

  return (
    <Card>
      <CardHeader>
        <CardTitle>Weekly digest email</CardTitle>
      </CardHeader>
      <CardBody className="space-y-3">
        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-brand"
            checked={d.opted_in}
            disabled={save.isPending}
            onChange={() =>
              save.mutate(!d.opted_in, {
                onSuccess: (r) =>
                  toast.success(r.opted_in ? 'You’ll get the weekly digest' : 'Weekly digest off'),
                onError: (e) => toast.error(errorText(e)),
              })
            }
          />
          Email me a summary of every app once a week
        </label>
        <p className="max-w-lg text-xs text-muted">{note}</p>
      </CardBody>
    </Card>
  )
}
