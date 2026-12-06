// Sample for own-js-path, own-js-ssrf, own-js-shell and own-js-xpath across files (NestJS): the
// controller hands request data to services injected through its constructor, and the services
// use it as a file path, an outgoing address, a program to run and an XPath query. The places
// are in service_vulnerable_files.ts, where the expect marks are.
import { Controller, Get, Query } from '@nestjs/common'
import { ReportFiles, ReportRunner } from './service_vulnerable_files'

@Controller('reports')
export class ReportsController {
  constructor (
    private readonly files: ReportFiles,
    private readonly runner: ReportRunner
  ) {}

  @Get('file')
  async file (@Query('path') path: string): Promise<unknown> {
    return await this.files.open(path)
  }

  @Get('run')
  async run (@Query('command') command: string): Promise<unknown> {
    return await this.runner.launch(command)
  }

  @Get('query')
  query (@Query('xpath') expression: string): unknown {
    return this.runner.select(expression)
  }
}
