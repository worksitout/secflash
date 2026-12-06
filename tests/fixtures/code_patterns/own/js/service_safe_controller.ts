// Careful counterpart of service_vulnerable_controller.ts: the services check what they are
// handed (a folder it must stay in, a list of programs), take only a number, or are handed the
// app's own text.
import { Controller, Get, Query } from '@nestjs/common'
import { ArchiveFiles, ArchiveRunner } from './service_safe_files'

@Controller('archive')
export class ArchiveController {
  constructor (
    private readonly files: ArchiveFiles,
    private readonly runner: ArchiveRunner
  ) {}

  @Get('file')
  async file (@Query('path') path: string): Promise<unknown> {
    return await this.files.open(path)
  }

  @Get('run')
  async run (@Query('command') command: string): Promise<unknown> {
    return await this.runner.launch(command)
  }

  @Get('daily')
  async daily (): Promise<unknown> {
    return await this.files.open('reports/daily.csv')
  }
}
