// Careful counterpart of code_vulnerable_vm.ts: the sandbox hands the fixed code only the app's
// own values, or a request value that the code only reads as JSON.
import vm from 'node:vm'
import type { Request, Response } from 'express'

export function total (req: Request, res: Response): void {
  const sandbox = { prices: [3, 4], result: 0 }
  vm.runInNewContext('result = prices.reduce((a, b) => a + b, 0)', sandbox)
  const box = { text: req.body.text }
  res.json(vm.runInNewContext('JSON.parse(text)', box))
}
