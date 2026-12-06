// NameCard: the name teammates see on issues you work (assignee, notes) instead of an email. Optional;
// without one you show as "User <id>".
// Uses: api client, hooks.useMe, ui/*, sonner, lib/utils. Used by: AccountTab.
import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { api, call } from '@/api/client'
import { useMe } from '@/api/hooks'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { errorText } from '@/lib/utils'

export function NameCard() {
  const me = useMe()
  const qc = useQueryClient()
  const [draft, setDraft] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const saved = me.data?.name ?? ''
  const value = draft ?? saved

  async function save(e: React.FormEvent) {
    e.preventDefault()
    setBusy(true)
    try {
      await call(api.PUT('/api/auth/account/name', { body: { name: value.trim() } }))
      await qc.invalidateQueries({ queryKey: ['me'] })
      void qc.invalidateQueries({ queryKey: ['people'] })
      setDraft(null)
      toast.success('Name saved')
    } catch (err) {
      toast.error(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Name</CardTitle>
      </CardHeader>
      <CardBody>
        <form onSubmit={save} className="flex max-w-sm items-center gap-2">
          <Input
            aria-label="Name"
            placeholder="Shown on issues instead of your email"
            maxLength={60}
            value={value}
            onChange={(e) => setDraft(e.target.value)}
          />
          <Button type="submit" variant="secondary" disabled={busy || value.trim() === saved}>
            Save
          </Button>
        </form>
      </CardBody>
    </Card>
  )
}
