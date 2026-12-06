import { supabase } from '../../lib/supabase'
export default function SignUp() {
  supabase.auth.signUp({ email: 'a', password: 'b' })
  return null
}
