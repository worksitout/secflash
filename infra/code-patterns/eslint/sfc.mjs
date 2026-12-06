// Reads Vue and Svelte single-file components for run-eslint.mjs without a framework parser: an
// ESLint processor that hands each <script> block to the JS/TS rules with the text before it
// blanked out (so lines and columns stay those of the original file), and reports v-html and
// {@html} whose value isn't a constant string, a sanitizer call (DOMPurify.sanitize(...)) or a
// method or computed value of the same file that only returns one. Other template expressions
// are not read.
// Uses: html-safe.mjs (the sanitizer name test); plain text scanning, no repo config, no module
// loading. Used by: run-eslint.mjs.
import { sanitizerName } from './html-safe.mjs'

// Comments, scripts and styles, whichever starts first: a commented-out script is no script, and
// a "<!--" inside a script is code. Attribute values may hold ">" (generic="T extends A<B>").
const BLOCKS =
  /<!--[\s\S]*?-->|<(script|style)\b((?:"[^"]*"|'[^']*'|[^>"'])*)>([\s\S]*?)<\/\1\s*>/gi
const EXTENSIONS = { '': 'js', js: 'js', javascript: 'js', jsx: 'jsx', ts: 'ts', typescript: 'ts', tsx: 'tsx' }
const SCRIPT_TYPES = new Set(['', 'module', 'text/javascript', 'application/javascript', 'text/typescript'])
// v-html, and the same thing spelled as a bound DOM property (:innerHTML, v-bind:inner-html).
const V_HTML = /(?:\bv-html|(?::|\bv-bind:)\.?inner-?html)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi
const SVELTE_HTML = /\{@html\s/g
const CONSTANT = /^\s*(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\$]|\\.|\$(?!\{))*`)?\s*$/
const HTML_RULE = 'sf/html-from-values'
// One call, with the object it is called on: DOMPurify.sanitize(x), this.$sanitize(x), escapeHtml(x).
const CALL = /^\s*(?:this\s*\.\s*)?(?:([\w$]+)\s*\.\s*)?([\w$]+)\s*\(([\s\S]*)\)\s*;?\s*$/
// name, this.name or name(arguments): something the script block defines.
const REFERENCE = /^\s*(?:this\.)?([A-Za-z_$][\w$]*)\s*(?:\((?:[^()]|\([^()]*\))*\))?\s*$/

const blank = (text) => text.replace(/[^\r\n]/g, ' ')
const lineAt = (text, index) => text.slice(0, index).split('\n').length

function attribute(attrs, name) {
  const found = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"']+))`, 'i').exec(attrs)
  return found ? (found[1] ?? found[2] ?? found[3]).trim().toLowerCase() : ''
}

// The file extension a <script> block is linted as, or null when it isn't JavaScript or
// TypeScript (JSON-LD, CoffeeScript, a template type).
function scriptExtension(attrs) {
  const type = attribute(attrs, 'type')
  if (!SCRIPT_TYPES.has(type)) return null
  const lang = attribute(attrs, 'lang') || (type === 'text/typescript' ? 'ts' : '')
  return EXTENSIONS[lang] ?? null
}

// The index of the "}" that closes an expression starting at `from`, skipping strings; -1 if none.
function closingBrace(text, from) {
  let depth = 0
  let quote = ''
  for (let i = from; i < text.length; i++) {
    const c = text[i]
    if (quote) {
      if (c === '\\') i++
      else if (c === quote) quote = ''
    } else if (c === '"' || c === "'" || c === '`') quote = c
    else if (c === '{') depth++
    else if (c === '}') {
      if (depth === 0) return i
      depth--
    }
  }
  return -1
}

// Whether a piece of code is one call of a function named as a sanitizer or an escaper.
const SANITIZED = {
  test(code) {
    const call = CALL.exec(code)
    if (!call || !sanitizerName(call[2], call[1] ?? '')) return false
    // The call's own bracket closes at the end: sanitize(a) + raw(b) is not one call.
    let depth = 0
    const args = call[3]
    for (let i = 0; i < args.length; i++) {
      if (args[i] === '(') depth++
      else if (args[i] === ')' && --depth < 0) return false
    }
    return true
  },
}

// Whether every definition of `name` in the script blocks (a method, a computed value, a function)
// hands back sanitized HTML: each return is a sanitizer call or a constant string, at least one
// the former. No definition found, or one we can't read: false.
function returnsSanitized(scripts, name) {
  const start = new RegExp(
    String.raw`(?:^|[\s,{;])(?:async\s+)?(?:function\s+)?` + name.replace(/\$/g, '\\$') +
      String.raw`\s*(?:\([^)]*\)\s*\{|[:=]\s*(?:async\s*)?(?:function\s*\([^)]*\)\s*\{|\([^)]*\)\s*=>\s*\{?` +
      String.raw`|computed\s*\(\s*(?:\(\)\s*=>|function\s*\(\))\s*\{?))`,
    'g',
  )
  let defined = 0
  for (const script of scripts) {
    for (const found of script.matchAll(start)) {
      defined++
      const from = found.index + found[0].length
      if (!found[0].endsWith('{')) {
        // () => DOMPurify.sanitize(x): the one expression, up to the end of its line.
        const line = script.slice(from).split('\n')[0].replace(/\)?\s*[,;]?\s*$/, '')
        if (!SANITIZED.test(line) && !SANITIZED.test(`${line})`)) return false
        continue
      }
      const end = closingBrace(script, from)
      if (end < 0) return false
      const returns = [...script.slice(from, end).matchAll(/\breturn\b([^;\n]*)/g)].map((r) => r[1])
      if (!returns.some((r) => SANITIZED.test(r))) return false
      if (!returns.every((r) => SANITIZED.test(r) || CONSTANT.test(r))) return false
    }
  }
  return defined > 0
}

function safeHtml(value, scripts) {
  if (CONSTANT.test(value) || SANITIZED.test(value)) return true
  const name = REFERENCE.exec(value)?.[1]
  return Boolean(name) && returnsSanitized(scripts, name)
}

// Lines in the markup (comments, scripts and styles already blanked) where raw HTML is set from
// something other than a constant string or sanitized HTML.
function rawHtmlLines(markup, svelte, scripts) {
  const lines = []
  if (svelte) {
    for (const found of markup.matchAll(SVELTE_HTML)) {
      const start = found.index + found[0].length
      const end = closingBrace(markup, start)
      if (end < 0 || !safeHtml(markup.slice(start, end), scripts)) lines.push(lineAt(markup, found.index))
    }
  } else {
    for (const found of markup.matchAll(V_HTML)) {
      if (!safeHtml(found[1] ?? found[2], scripts)) lines.push(lineAt(markup, found.index))
    }
  }
  return lines
}

// (script blocks as ESLint wants them, lines with raw HTML from a value) for one component file.
export function readComponent(text, filename) {
  const blocks = []
  const scripts = []
  let markup = ''
  let last = 0
  for (const found of text.matchAll(BLOCKS)) {
    const [whole, tag, attrs, body] = found
    markup += text.slice(last, found.index) + blank(whole)
    last = found.index + whole.length
    if (!tag || tag.toLowerCase() !== 'script' || !body.trim()) continue
    const extension = scriptExtension(attrs)
    if (!extension) continue
    scripts.push(body)
    const bodyStart = last - body.length - /<\/script\s*>$/i.exec(whole)[0].length
    blocks.push({
      text: blank(text.slice(0, bodyStart)) + body,
      filename: `${blocks.length}.${extension}`,
    })
  }
  markup += text.slice(last)
  return { blocks, htmlLines: rawHtmlLines(markup, filename.toLowerCase().endsWith('.svelte'), scripts) }
}

const pending = new Map() // file -> lines found by preprocess, until its postprocess

export const sfcProcessor = {
  meta: { name: 'secflash-sfc', version: '1' },
  supportsAutofix: false,
  preprocess(text, filename) {
    const { blocks, htmlLines } = readComponent(text, filename)
    pending.set(filename, htmlLines)
    return blocks
  },
  postprocess(messages, filename) {
    const lines = pending.get(filename) ?? []
    pending.delete(filename)
    const html = lines.map((line) => ({
      ruleId: HTML_RULE, severity: 2, message: 'HTML set from a value', line, column: 1,
    }))
    return [...messages.flat(), ...html]
  },
}
