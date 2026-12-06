import { createClient } from '@supabase/supabase-js'
import { secureStorage } from './secure'

export const supabase = createClient(
  process.env.EXPO_PUBLIC_SUPABASE_URL!,
  process.env.EXPO_PUBLIC_SUPABASE_ANON_KEY!,
  { auth: { storage: secureStorage, autoRefreshToken: true, persistSession: true } },
)
