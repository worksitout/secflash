// Grades content security policies with Google's CSP Evaluator: reads a JSON list of policy
// strings on stdin and writes, for each one, the evaluator's findings as JSON on stdout.
// Pure text in, text out: it fetches nothing and runs nothing from the policy.
// Uses: csp_evaluator (pinned in package.json). Used by: worker/jobs/security/csp_grade.py
// (node run-csp.mjs < policies.json).
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'

const require = createRequire(import.meta.url)
const { CspEvaluator } = require('csp_evaluator/dist/evaluator.js')
const { CspParser } = require('csp_evaluator/dist/parser.js')

const policies = JSON.parse(readFileSync(0, 'utf8'))
const out = policies.map((text) => {
  const parsed = new CspParser(String(text)).csp
  return new CspEvaluator(parsed).evaluate().map((f) => ({
    type: f.type,
    severity: f.severity,
    directive: f.directive,
    value: f.value ?? '',
  }))
})
process.stdout.write(JSON.stringify(out))
