// Sample for own-js-xpath (NestJS): text from the request becomes part of an XPath query.
// The query is run by a service in another file, so the text is reported where it is built.
import { Controller, Get, Query } from '@nestjs/common'
import xpath from 'xpath'
import { DealersService } from './dealers.service'

@Controller('dealers')
export class DealersController {
  constructor (private readonly dealers: DealersService) {}

  @Get('login')
  login (@Query('name') name: string, @Query('pin') pin: string): string {
    const query = `//dealers/dealer[name/text()='${name}' and pin/text()='${pin}']/*` // expect: own-js-xpath
    return this.dealers.read(query)
  }

  @Get('raw')
  raw (@Query('q') q: string): unknown {
    return xpath.select(q, this.dealers.document()) // expect: own-js-xpath
  }
}
