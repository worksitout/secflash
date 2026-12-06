// Runs ESLint over a list of JS/TS files from a cloned repo with SecFlash's own fixed config only:
// a few eslint-plugin-security rules plus our own "sf" rules (sf-rules.mjs). Vue and Svelte files
// go through sfc.mjs, which hands over their <script> blocks. Never loads the repo's ESLint
// config, plugins, parser options or tsconfig, and ignores its inline comments.
// Uses: eslint, eslint-plugin-security, @typescript-eslint/parser (pinned in package.json),
// sf-rules.mjs, sfc.mjs. Used by: worker/jobs/code_patterns (node run-eslint.mjs <root> <file list json>).
import { readFileSync } from 'node:fs'
import { relative, sep } from 'node:path'
import { ESLint } from 'eslint'
import security from 'eslint-plugin-security'
import tsParser from '@typescript-eslint/parser'
import { DROP, KEEP, sf } from './sf-rules.mjs'
import { sfcProcessor } from './sfc.mjs'

const RULES = {
  'security/detect-eval-with-expression': 'error',
  'security/detect-child-process': 'error',
  'security/detect-unsafe-regex': 'error',
  'security/detect-bidi-characters': 'error',
  'security/detect-disable-mustache-escape': 'error',
  'security/detect-no-csrf-before-method-override': 'error',
  'security/detect-pseudoRandomBytes': 'error',
  ...Object.fromEntries(Object.keys(sf.rules).map((r) => [`sf/${r}`, 'error'])),
}

function config(files, jsx) {
  return {
    files,
    plugins: { security, sf },
    languageOptions: {
      parser: tsParser,
      // No `project`: the parser never reads the repo's tsconfig.
      parserOptions: { ecmaVersion: 'latest', sourceType: 'module', ecmaFeatures: { jsx } },
    },
    linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'off' },
    rules: RULES,
  }
}

// A hidden bidirectional character written inside a regex literal (or its character class) is
// code that finds or strips such characters, not one hiding in the source: reported as its own,
// informational rule. A line is checked on its own; regexes spanning lines can't exist.
const REGEX_LITERAL = /(?:^|[(,=:[!&|?{};]|\breturn)\s*(\/(?![/*])(?:[^/\\\n[]|\\.|\[(?:[^\]\\\n]|\\.)*\])+\/[a-z]*)/g
function bidiInRegex(text, line, column) {
  const row = text.split('\n')[line - 1]
  if (row === undefined) return false
  const at = column - 1
  for (const m of row.matchAll(REGEX_LITERAL)) {
    const start = m.index + m[0].length - m[1].length
    if (at >= start && at < start + m[1].length) return true
  }
  return false
}

// What our rules say about another rule's results on a line: DROP takes that rule's result away
// (a shell command made of constants), KEEP is needed for it to stay (a regex we couldn't check
// ourselves keeps the cruder check's word). Returns the messages that are findings.
const NEEDS_KEEP = new Set(['security/detect-unsafe-regex'])
function settle(messages) {
  const said = new Set()
  for (const m of messages) {
    for (const mark of [DROP, KEEP]) {
      if (m.ruleId && m.message.startsWith(mark)) said.add(`${mark}${m.message.slice(mark.length)}:${m.line}`)
    }
  }
  return messages.filter((m) => {
    if (!m.ruleId) return true
    if (m.message.startsWith(DROP) || m.message.startsWith(KEEP)) return false
    if (said.has(`${DROP}${m.ruleId}:${m.line}`)) return false
    return !NEEDS_KEEP.has(m.ruleId) || said.has(`${KEEP}${m.ruleId}:${m.line}`)
  })
}

function ruleOf(m, text) {
  if (m.ruleId === 'security/detect-bidi-characters' && text && bidiInRegex(text, m.line, m.column)) {
    return 'sf/bidi-in-regex'
  }
  return m.ruleId
}

async function main() {
  const [root, listFile] = process.argv.slice(2)
  const files = JSON.parse(readFileSync(listFile, 'utf8'))
  const eslint = new ESLint({
    cwd: root,
    overrideConfigFile: true, // no eslint.config.* lookup in the repo
    overrideConfig: [
      config(['**/*.{js,jsx,mjs,cjs,tsx}'], true),
      config(['**/*.{ts,mts,cts}'], false),
      // Their script blocks are linted as <file>/<n>.js or .ts by the two entries above.
      { files: ['**/*.{vue,svelte}'], processor: sfcProcessor },
    ],
    allowInlineConfig: false,
    ignore: false,
    globInputPaths: false, // file names like pages/[id].tsx are paths, not globs
    errorOnUnmatchedPattern: false,
    warnIgnored: false,
  })
  const results = await eslint.lintFiles(files)
  const out = results
    .map((r) => ({ filePath: r.filePath, messages: settle(r.messages) }))
    .filter((r) => r.messages.length)
    .map((r) => {
      let text = ''
      if (r.messages.some((m) => m.ruleId === 'security/detect-bidi-characters')) {
        try {
          text = readFileSync(r.filePath, 'utf8')
        } catch {
          text = '' // a script block inside a component: no file of its own
        }
      }
      return {
        file: relative(root, r.filePath).split(sep).join('/'),
        messages: r.messages.map((m) => ({
          rule: ruleOf(m, text),
          line: m.line,
          message: m.ruleId ? m.message : 'parse error',
        })),
      }
    })
  process.stdout.write(JSON.stringify(out))
}

main().catch((err) => {
  process.stderr.write(String(err && err.message ? err.message : err).slice(0, 300))
  process.exit(2)
})
