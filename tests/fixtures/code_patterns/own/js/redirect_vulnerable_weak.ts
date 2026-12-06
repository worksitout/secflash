// Sample for own-js-redirect-weak: the address is only tested for holding an allowed one, so
// https://evil.example/?https://shop.example.com passes. Also NestJS's { url } written short.
import express from 'express'
import { Controller, Get, Query, Redirect } from '@nestjs/common'

const partners = ['https://shop.example.com', 'https://help.example.com']

export const isRedirectOk = (address: string) => {
  let ok = false
  for (const partner of partners) {
    ok = ok || address.includes(partner) // expect: own-js-redirect-weak
  }
  return ok
}

const app = express()

app.get('/leave', (req, res) => {
  const to = req.query.to as string
  if (to.indexOf('example.com') === -1) return res.status(400).end()
  res.redirect(to) // expect: own-js-redirect-weak
})

@Controller('links')
export class LinksController {
  @Get('follow')
  @Redirect()
  follow (@Query('url') url: string) {
    return { url } // expect: own-js-redirect
  }
}
