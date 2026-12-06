// Saves settings from the Integrations pop-up with a toast either way; resolves false when the save
// failed, so a form can keep what was typed.
// Uses: hooks-alerts (useSaveSettings), sonner, lib/utils. Used by: KeyFields, EmailFields.
import { toast } from 'sonner'
import { useSaveSettings } from '@/api/hooks-alerts'
import { errorText } from '@/lib/utils'

export function useSave() {
  const save = useSaveSettings()
  async function put(body: Record<string, string>, done: string): Promise<boolean> {
    try {
      await save.mutateAsync(body)
      toast.success(done)
      return true
    } catch (e) {
      toast.error(errorText(e))
      return false
    }
  }
  return { put, busy: save.isPending }
}
