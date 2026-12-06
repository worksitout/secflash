import { supabase } from '../../src/lib/supabase'

export default function DeleteAccount() {
  async function remove() {
    await supabase.functions.invoke('delete-account')
    await supabase.auth.signOut()
  }
  return null
}
