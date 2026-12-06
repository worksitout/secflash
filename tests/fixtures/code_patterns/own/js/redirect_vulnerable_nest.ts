// Sample for own-js-redirect (NestJS): a query value is the redirect's address.
import { Controller, Get, Query, Redirect, Res } from '@nestjs/common'
import type { Response } from 'express'

@Controller('go')
export class GoController {
  @Get()
  leave(@Query('to') to: string, @Res() res: Response) {
    return res.redirect(to) // expect: own-js-redirect
  }

  @Get('docs')
  @Redirect()
  docs(@Query('page') page: string) {
    return { url: page } // expect: own-js-redirect
  }
}
