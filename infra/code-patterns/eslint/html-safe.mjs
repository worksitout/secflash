// Whether a value set as HTML is harmless, as far as one file shows: a constant, the output of a
// function named as a sanitizer or an escaper, an imported .svg file, the element's own content,
// JSON made of constants, or text built only from such parts (also through replace, map and join).
// Uses: values.mjs (the resolver, calleeName, unwrap). Used by: sf-rules.mjs, sfc.mjs.
import { calleeName, unwrap } from './values.mjs'

// Names that say the opposite, or escape for something that is not HTML.
const NOT_SAFE = /unescape|unsaniti[sz]|desaniti[sz]|unsafe|dangerous/i
const NOT_HTML = /escape_?(reg|sql|shell|ur[il]|css|selector|json|csv|quote|path|id|unicode|like|glob|cmd|arg)/i
const SANITIZES = /saniti[sz]e|purify|safe_?html/i
const XSS = /^(filter_?)?xss$|^xss_?(filter|clean)$/i
const ESCAPES = /^(html_?|xml_?)?escape/i
const ENCODES = /^(html_?encode|encode_?html\w*|encode_?(html_?)?entities|html_?entities(_?encode)?|htmlspecialchars)$/i
const ENTITY_LIBRARY = /^(he|entities|html_?entities)$/i
const NOT_HTML_OWNER = /^(css|regexp?)$/i
// Text methods that give back the text they were called on, with constants put in at most.
const TEXT_EDITS = new Set(['replace', 'replaceAll', 'trim', 'trimStart', 'trimEnd', 'toString'])
const FUNCTIONS = new Set(['ArrowFunctionExpression', 'FunctionExpression'])
const OWN_CONTENT = new Set(['innerHTML', 'outerHTML'])

// A function that sanitizes or escapes HTML, going by its name: sanitizeHtml, DOMPurify.sanitize,
// markdownToSafeHTML, escapeHtml, _.escape, he.encode, xss. `owner` is the object it is called on.
export function sanitizerName(name, owner = '') {
  if (!name || NOT_SAFE.test(name)) return false
  if (SANITIZES.test(name) || XSS.test(name) || ENCODES.test(name)) return true
  if (ESCAPES.test(name)) return !NOT_HTML.test(name) && !NOT_HTML_OWNER.test(owner)
  return name === 'encode' && ENTITY_LIBRARY.test(owner)
}

function ownerName(call) {
  const callee = call.callee
  if (callee.type !== 'MemberExpression') return ''
  const owner = unwrap(callee.object)
  if (owner.type === 'Identifier') return owner.name
  return owner.type === 'MemberExpression' && !owner.computed ? owner.property.name : ''
}

export function makeHtmlSafe(context, values) {
  const sourceCode = context.sourceCode

  // The values a function body hands back, nested functions left out.
  function returned(node, out = []) {
    if (node.type === 'ReturnStatement') {
      if (node.argument) out.push(node.argument)
      return out
    }
    if (node.type.includes('Function')) return out
    for (const key of sourceCode.visitorKeys[node.type] ?? []) {
      const child = node[key]
      for (const c of Array.isArray(child) ? child : [child]) {
        if (c && typeof c.type === 'string') returned(c, out)
      }
    }
    return out
  }

  // `target` is the element being written to, for "its own content"; null when there is none.
  function safe(node, target = null) {
    const own = target ? sourceCode.getText(target) : null
    const every = (n) => values.every(n, leaf)

    // Constants only, inside objects and lists too: what JSON.stringify may be given.
    const data = (n) =>
      values.every(n, (d) => {
        if (d.type === 'ObjectExpression') {
          return d.properties.every((p) => p.type === 'Property' && !p.computed && data(p.value))
        }
        if (d.type === 'ArrayExpression') {
          return d.elements.every((e) => e && e.type !== 'SpreadElement' && data(e))
        }
        return undefined
      })

    // list.map((x) => `<li>${escapeHtml(x)}</li>`).join(''), or [a, b].join('').
    function joined(call, list) {
      if (!call.arguments.every(values.fixed)) return false
      if (list.type === 'ArrayExpression') {
        return list.elements.every((e) => e && e.type !== 'SpreadElement' && every(e))
      }
      const fn = list.type === 'CallExpression' && calleeName(list) === 'map' ? list.arguments[0] : null
      if (!fn || !FUNCTIONS.has(fn.type)) return false
      const results = fn.body.type === 'BlockStatement' ? returned(fn.body) : [fn.body]
      return results.length > 0 && results.every(every)
    }

    function leaf(n) {
      if (n.type === 'Identifier') return values.asset(n) ? true : undefined
      if (n.type === 'MemberExpression') {
        const content = !n.computed && OWN_CONTENT.has(n.property.name)
        return content && own !== null && sourceCode.getText(n.object) === own ? true : undefined
      }
      if (n.type !== 'CallExpression') return undefined
      const name = calleeName(n)
      if (sanitizerName(name, ownerName(n))) return true
      if (n.callee.type !== 'MemberExpression') return false
      const on = unwrap(n.callee.object)
      if (name === 'stringify' && on.type === 'Identifier' && on.name === 'JSON') {
        return n.arguments.length > 0 && data(n.arguments[0])
      }
      if (name === 'join') return joined(n, on)
      // A replacement that is a constant adds nothing from outside.
      return TEXT_EDITS.has(name) && n.arguments.slice(1).every(values.fixed) && every(on)
    }

    return every(node)
  }

  // el = document.createElement('style'): what is written into it is read as CSS, never as HTML.
  function styleElement(node) {
    const made = node.type === 'Identifier' ? values.initOf(node) : null
    const tag = made?.type === 'CallExpression' && calleeName(made) === 'createElement' ? made.arguments[0] : null
    return tag?.type === 'Literal' && typeof tag.value === 'string' && tag.value.toLowerCase() === 'style'
  }

  return { safe, styleElement }
}
