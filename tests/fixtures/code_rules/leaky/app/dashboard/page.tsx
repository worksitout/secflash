'use client'

import { createClient } from '@supabase/supabase-js'

// Admin view: reads every user's notes.
const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!,
)

export default function Dashboard() {
  return <button onClick={() => admin.from('notes').select('*')}>Load</button>
}
