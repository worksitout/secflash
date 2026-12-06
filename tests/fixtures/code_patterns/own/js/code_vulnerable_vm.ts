// Sample for own-js-code with vm: the code text is fixed, but it runs (or, with js-yaml below 4
// as package.json here asks for, loads) a value the sandbox object hands it from the request.
import vm from 'node:vm'
import yaml from 'js-yaml'
import { eval as safeEval } from 'notevil'
import type { Request, Response } from 'express'

export function order ({ body }: Request, res: Response): void {
  const lines = body.lines || ''
  const sandbox = { safeEval, lines }
  vm.createContext(sandbox)
  vm.runInContext('safeEval(lines)', sandbox, { timeout: 2000 }) // expect: own-js-code
  res.json({ ok: true })
}

export function complaint ({ file }: Request, res: Response): void {
  const data = file?.buffer.toString()
  const box = { yaml, data }
  vm.createContext(box)
  res.send(vm.runInContext('JSON.stringify(yaml.load(data))', box)) // expect: own-js-code
}
