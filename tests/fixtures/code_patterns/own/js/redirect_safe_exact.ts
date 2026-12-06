// Careful version: the address has to be one of the allowed ones, whole.
import express from 'express'
import { Controller, Get, Query, Redirect } from '@nestjs/common'

const partners = new Set(['https://shop.example.com', 'https://help.example.com'])

export const isRedirectOk = (address: string) => {
  let ok = false
  for (const partner of partners) {
    ok = ok || address === partner
  }
  return ok
}

export function redirectTargets (text: string) {
  return text.split(',').filter((part) => partners.has(part))
}

// Not a check at all: it only looks for a "?" to add a query to the app's own address.
export function redirectWithReason (address: string, reason: string) {
  return `${address}${address.includes('?') ? '&' : '?'}reason=${encodeURIComponent(reason)}`
}

// The address is parsed and its origin compared, after a look at how it starts.
export const safeRedirect = (address: string) => {
  if (address.indexOf('https://') !== 0) return '/'
  const parsed = new URL(address)
  return partners.has(parsed.origin) ? address : '/'
}

const app = express()

app.get('/leave', (req, res) => {
  const to = req.query.to as string
  if (!partners.has(to)) return res.status(400).end()
  res.redirect(to)
})

@Controller('links')
export class LinksController {
  @Get('home')
  @Redirect()
  home (@Query('tab') tab: string) {
    const url = '/home'
    return { url }
  }
}

// cal.com's OAuth flow: the code leaves unless the address is one the client registered, well
// above the redirect.
const isOriginAllowed = (address: string, allowed: string[]) => allowed.includes(new URL(address).origin)
app.post('/authorize', async (req, res) => {
  const body = req.body
  const client = await clients.find(req.params.clientId)
  if (!client) {
    throw new Error('Unknown client')
  }

  if (!isOriginAllowed(body.redirectUri, client.redirectUris)) {
    throw new Error("Invalid 'redirect_uri' value.")
  }

  const already = await tokens.find(client.id, req.user.id)

  if (already) {
    throw new Error('Already authorized.')
  }

  const { id } = await tokens.create(client.id, req.user.id)

  return res.redirect(`${body.redirectUri}?code=${id}`)
})
