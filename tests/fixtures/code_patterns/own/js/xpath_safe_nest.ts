// Careful version: the query is the app's own text; the visitor's value is a number, or is
// compared after the nodes are read.
import { Controller, Get, Query } from '@nestjs/common'
import xpath from 'xpath'
import { DealersService } from './dealers.service'

@Controller('dealers')
export class DealersController {
  constructor (private readonly dealers: DealersService) {}

  @Get('by-name')
  byName (@Query('name') name: string): unknown[] {
    const all = xpath.select('//dealers/dealer', this.dealers.document()) as Element[]
    return all.filter((node) => node.getAttribute('name') === name)
  }

  @Get('nth')
  nth (@Query('n') n: string): unknown {
    const index = parseInt(n, 10)
    return xpath.select(`//dealers/dealer[${index}]`, this.dealers.document())
  }

  @Get('path')
  path (@Query('page') page: string): string {
    return `/dealers/${page}/list[1]`
  }
}
