import 'server-only'
import { createClient } from '@supabase/supabase-js'

// Server only: the service key never reaches the browser.
export const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
)
