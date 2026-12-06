import { createClient } from 'npm:@supabase/supabase-js@2'

Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)
  const jwt = req.headers.get('Authorization')!.replace('Bearer ', '')
  const { data } = await admin.auth.getUser(jwt)
  await admin.auth.admin.deleteUser(data.user!.id)
  return new Response('ok')
})
