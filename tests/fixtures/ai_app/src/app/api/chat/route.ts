// Fixture for the AI bill of materials tests: a chat route with agent tools. Never run.
import { openai } from '@ai-sdk/openai'
import { streamText, tool } from 'ai'
import sgMail from '@sendgrid/mail'
import Stripe from 'stripe'
import { z } from 'zod'
import { prisma } from '@/lib/db'

const stripe = new Stripe(process.env.STRIPE_KEY ?? '')

export async function POST(req: Request) {
  const { messages } = await req.json()
  const result = streamText({
    model: openai('gpt-4.1-mini'),
    messages,
    tools: {
      searchProducts: tool({
        description: 'Search the catalogue',
        parameters: z.object({ q: z.string() }),
        execute: async ({ q }) => prisma.product.findMany({ where: { name: { contains: q } } }),
      }),
      lookupOrder: tool({
        description: 'Find an order and its customer',
        parameters: z.object({ id: z.string() }),
        execute: async ({ id }) =>
          prisma.order.findUnique({ where: { id }, include: { customer: true } }),
      }),
      issueRefund: tool({
        description: 'Refund an order',
        parameters: z.object({ charge: z.string(), amount: z.number() }),
        execute: async ({ charge, amount }) => stripe.refunds.create({ charge, amount }),
      }),
      sendEmail: tool({
        description: 'Email the customer',
        parameters: z.object({ to: z.string(), text: z.string() }),
        execute: async ({ to, text }) => sgMail.send({ to, from: 'shop@example.com', text }),
      }),
      fetchUrl: tool({
        description: 'Read a web page',
        parameters: z.object({ url: z.string() }),
        execute: async ({ url }) => (await fetch(url)).text(),
      }),
    },
  })
  return result.toDataStreamResponse()
}
