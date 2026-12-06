// Second half of the careful cross-file sample: each method checks its parameter before the
// dangerous call, so nothing here is reported.
import { Injectable } from '@nestjs/common'
import { execFile } from 'child_process'
import * as fs from 'fs'
import * as path from 'path'

const ROOT = path.resolve('archive')
const PROGRAMS = new Set(['ls', 'du'])

@Injectable()
export class ArchiveFiles {
  async open (file: string): Promise<unknown> {
    const full = path.resolve(ROOT, file)
    if (full.startsWith(ROOT + path.sep)) {
      return fs.createReadStream(full)
    }
    throw new Error('outside the archive')
  }
}

@Injectable()
export class ArchiveRunner {
  async launch (command: string): Promise<unknown> {
    if (!PROGRAMS.has(command)) {
      throw new Error('not allowed')
    }
    return execFile(command, ['-la'])
  }
}
