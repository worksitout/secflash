import Stripe from 'stripe'
import { db } from '@/lib/db'

export async function POST(req: Request) {
  const event = await req.json()
  if (event.type === 'checkout.session.completed') {
    await db.user.update({ where: { id: event.data.object.client_reference_id }, data: { plan: 'pro' } })
  }
  return new Response('ok')
}
