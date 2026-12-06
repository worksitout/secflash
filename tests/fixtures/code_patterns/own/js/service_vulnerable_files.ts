// Second half of the cross-file sample: nothing here reads the request. What the controller in
// service_vulnerable_controller.ts hands over reaches a file path, an outgoing address (through
// a helper class made with new), a program to run and an XPath query.
import { Injectable } from '@nestjs/common'
import axios from 'axios'
import { spawn } from 'child_process'
import * as fs from 'fs'
import xpath from 'xpath'

export class RemoteReports {
  async fetch (address: string): Promise<string> {
    const { data } = await axios.get(address) // expect: own-js-ssrf
    return data
  }
}

@Injectable()
export class ReportFiles {
  private remote = new RemoteReports()

  async open (file: string): Promise<unknown> {
    if (file.startsWith('http')) {
      return await this.remote.fetch(file)
    }
    return fs.createReadStream(file) // expect: own-js-path
  }
}

@Injectable()
export class ReportRunner {
  private readonly doc: unknown = null

  async launch (command: string): Promise<unknown> {
    const [program, ...args] = command.split(' ')
    return spawn(program, args) // expect: own-js-shell
  }

  select (expression: string): unknown {
    return this.pick(expression)
  }

  private pick (expression: string): unknown {
    return xpath.select(expression, this.doc as Node) // expect: own-js-xpath
  }
}
