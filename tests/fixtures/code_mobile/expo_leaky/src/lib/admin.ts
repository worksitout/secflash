import { createClient } from '@supabase/supabase-js'

// used to clean up test rows from the app
export const admin = createClient(
  process.env.EXPO_PUBLIC_SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
)
