// SecFlash's own ESLint rules ("sf/..."): SQL built from strings, code run from strings, shell
// commands, TLS checks off, weak crypto, HTML set from values and regexes that can take forever.
// Each leaves out what one file shows to be harmless (constants, bound placeholders, sanitized
// HTML, an HMAC, the app's own opt-in setting) and reports the rest.
// Uses: values.mjs, html-safe.mjs, slow-regex.mjs. Used by: run-eslint.mjs.
import { makeHtmlSafe } from './html-safe.mjs'
import { slowRegex } from './slow-regex.mjs'
import { builtString, calleeName, isStatic, makeResolver, unwrap } from './values.mjs'

const SQL_UPPER = /\b(SELECT\s[\s\S]*?\sFROM\s|INSERT\s+INTO\s|DELETE\s+FROM\s|UPDATE\s+\S+\s+SET\s|\sWHERE\s)/
const SQL_LOWER_START = /^\s*(select\s[\s\S]*?\sfrom\s|insert\s+into\s|delete\s+from\s|update\s+\S+\s+set\s)/i
const SQL_LOWER_SHAPE = /\b(where|values|join|order\s+by|group\s+by|limit)\b/i
const QUERY_CALLS = new Set([
  'query', 'execute', 'exec', 'raw', 'run', 'all', 'get', 'prepare', 'unsafe', 'sql',
  'queryRawUnsafe', 'executeRawUnsafe', '$queryRawUnsafe', '$executeRawUnsafe', 'whereRaw',
  'selectRaw', 'orderByRaw', 'havingRaw', 'joinRaw',
])
// A setting of the app itself that asks for the unsafe behaviour: ignoreTlsErrors, allowInsecure.
const OPT_IN = /ignore|insecure|unsafe|skip|verif|valid|tls|ssl|cert|self_?signed|strict|reject|allow|trust/i
// A hash that is not there for security, going by its name: cache keys, ETags, Gravatar addresses.
const NOT_SECURITY = /cache|etag|gravatar/i
const NTLM = /ntlm/i // the NTLM protocol fixes MD4, DES and HMAC-MD5: nothing the app can change
// Messages for run-eslint.mjs, not findings: "this line's result of another rule is wrong" and
// "we couldn't check this one, keep the other rule's result".
export const DROP = '@drop '
export const KEEP = '@keep '

function looksLikeSql(text) {
  return SQL_UPPER.test(text) || (SQL_LOWER_START.test(text) && SQL_LOWER_SHAPE.test(text))
}

function rule(create) {
  return { meta: { type: 'problem', schema: [] }, create }
}

function sqlRule(inCall) {
  return rule((context) => {
    const values = makeResolver(context)
    const check = (node) => {
      const parent = node.parent
      if (node.type === 'BinaryExpression' && parent && parent.type === 'BinaryExpression') return
      const built = builtString(node)
      if (!built || !built.dynamic || !looksLikeSql(built.text)) return
      const isCallArg =
        parent && parent.type === 'CallExpression' && parent.arguments.includes(node) &&
        QUERY_CALLS.has(calleeName(parent))
      if (isCallArg !== inCall) return
      // Bind markers, placeholder lists, constants and numbers pasted in are not values.
      if (values.sqlText(built.parts)) return
      context.report({ node, message: 'SQL text built from values' })
    }
    return { TemplateLiteral: check, BinaryExpression: check }
  })
}

// The names an expression reads: a.b.c gives a, b, c.
function namesIn(node, out = []) {
  if (!node || typeof node.type !== 'string') return out
  if (node.type === 'Identifier') out.push(node.name)
  for (const key of ['object', 'property', 'left', 'right', 'argument', 'test', 'callee', 'expression']) {
    namesIn(node[key], out)
  }
  return out
}

// Inside an `if` (or ?:) on one of the app's own opt-in settings.
function behindOption(node) {
  for (let up = node.parent; up; up = up.parent) {
    if ((up.type === 'IfStatement' || up.type === 'ConditionalExpression') && namesIn(up.test).some((n) => OPT_IN.test(n))) {
      return true
    }
  }
  return false
}

function tlsRule(optIn) {
  return rule((context) => {
    const off = (v) => v && v.type === 'Literal' && (v.value === false || v.value === '0' || v.value === 0)
    const keyName = (k) => (k.type === 'Identifier' ? k.name : k.type === 'Literal' ? String(k.value) : '')
    const report = (node, message) => {
      if (behindOption(node) === optIn) context.report({ node, message })
    }
    return {
      Property(node) {
        const k = keyName(node.key)
        if (['rejectUnauthorized', 'strictSSL'].includes(k) && node.value.type === 'Literal' && node.value.value === false) {
          report(node, 'Certificate check turned off')
        } else if (k === 'NODE_TLS_REJECT_UNAUTHORIZED' && off(node.value)) {
          report(node, 'Certificate checks turned off for the whole process')
        }
      },
      AssignmentExpression(node) {
        const l = node.left
        if (l.type !== 'MemberExpression') return
        const k = l.computed ? (l.property.type === 'Literal' ? String(l.property.value) : '') : l.property.name
        if (k === 'NODE_TLS_REJECT_UNAUTHORIZED' && off(node.right)) {
          report(node, 'Certificate checks turned off for the whole process')
        } else if (k === 'rejectUnauthorized' && node.right.type === 'Literal' && node.right.value === false) {
          report(node, 'Certificate check turned off')
        }
      },
    }
  })
}

// The function, variable or property a value ends up in, for "what is this hash for".
function namesAround(node) {
  const names = []
  for (let up = node.parent; up; up = up.parent) {
    if (up.type === 'VariableDeclarator' && up.id.type === 'Identifier') names.push(up.id.name)
    else if (up.type === 'AssignmentExpression') names.push(...namesIn(up.left))
    else if ((up.type === 'Property' || up.type === 'MethodDefinition') && !up.computed) names.push(up.key.name ?? '')
    else if (up.type === 'FunctionDeclaration' && up.id) names.push(up.id.name)
  }
  return names
}

function isNtlm(context) {
  return NTLM.test(context.filename ?? '') || NTLM.test(context.sourceCode.text)
}

export const sf = {
  rules: {
    // SQL text with values pasted in, passed straight to a query call (medium) or built
    // elsewhere (info: we can't see where it goes).
    'sql-concat-call': sqlRule(true),
    'sql-concat': sqlRule(false),
    // new Function(...), vm.runIn*Context(...), setTimeout("code" + x): code made from strings.
    'dynamic-code': rule((context) => {
      const check = (node) => {
        const name = calleeName(node)
        const args = node.arguments
        if (name === 'Function' && args.some((a) => !isStatic(a))) {
          context.report({ node, message: 'Function built from a string' })
        } else if (
          ['runInNewContext', 'runInThisContext', 'runInContext', 'compileFunction'].includes(name) &&
          args.length && !isStatic(args[0])
        ) {
          context.report({ node, message: 'vm code built from a string' })
        } else if (node.type === 'NewExpression' && name === 'Script' && args.length && !isStatic(args[0])) {
          context.report({ node, message: 'vm.Script built from a string' })
        } else if (
          ['setTimeout', 'setInterval'].includes(name) && args.length &&
          builtString(args[0])?.dynamic
        ) {
          context.report({ node, message: 'Timer code built from a string' })
        }
      }
      return { CallExpression: check, NewExpression: check }
    }),
    // execSync("cmd " + x), or spawn/execFile with shell: true and a command that isn't constant.
    // A command made only of constants (this file's own, or a local function's fixed arguments)
    // is not reported, here or by security/detect-child-process.
    'shell-command': rule((context) => {
      const text = context.sourceCode.text
      if (!text.includes('child_process')) return {}
      const values = makeResolver(context)
      return {
        CallExpression(node) {
          const name = calleeName(node)
          const first = node.arguments[0]
          if (!first || isStatic(first)) return
          if (['exec', 'execSync'].includes(name) && values.fixed(first)) {
            context.report({ node, message: `${DROP}security/detect-child-process` })
            return
          }
          if (name === 'execSync' && builtString(first)?.dynamic) {
            context.report({ node, message: 'Shell command built from values' })
            return
          }
          if (!['spawn', 'spawnSync', 'execFile', 'execFileSync'].includes(name)) return
          const opts = node.arguments.find((a) => a.type === 'ObjectExpression')
          const shell = opts?.properties.find(
            (p) => p.type === 'Property' && !p.computed && (p.key.name ?? p.key.value) === 'shell',
          )
          if (!shell || shell.value.type !== 'Literal' || shell.value.value !== true) return
          // Through a shell the argument list is part of the command text too.
          const list = node.arguments[1]
          const listFixed = !list || list === opts || (
            list.type === 'ArrayExpression' &&
            list.elements.every((e) => e && e.type !== 'SpreadElement' && values.fixed(e))
          )
          if (!values.fixed(first) || !listFixed) {
            context.report({ node, message: 'Command run through a shell with a value in it' })
          }
        },
      }
    }),
    // rejectUnauthorized: false, strictSSL: false, NODE_TLS_REJECT_UNAUTHORIZED = '0': always
    // (medium), or only when one of the app's own settings asks for it (info).
    'tls-off': tlsRule(false),
    'tls-off-option': tlsRule(true),
    // createCipheriv('des-...'|'rc4'|'aes-128-ecb'), the old createCipher: broken encryption.
    'weak-cipher': rule((context) => {
      if (isNtlm(context)) return {}
      return {
        CallExpression(node) {
          const name = calleeName(node)
          const alg = node.arguments[0]
          if (['createCipher', 'createDecipher'].includes(name)) {
            context.report({ node, message: 'Old createCipher (weak key derivation)' })
          } else if (
            ['createCipheriv', 'createDecipheriv'].includes(name) && alg && alg.type === 'Literal' &&
            typeof alg.value === 'string' && /^(des|rc2|rc4|bf|blowfish|cast)|-ecb$/i.test(alg.value)
          ) {
            context.report({ node, message: 'Weak cipher' })
          }
        },
      }
    }),
    // createHash('md5'|'sha1'): weak for passwords and signatures (info). Not an HMAC (MD5 and
    // SHA-1 still hold there), not NTLM code, not a hash named as a cache key or an ETag.
    'weak-hash': rule((context) => {
      if (isNtlm(context)) return {}
      return {
        CallExpression(node) {
          const alg = node.arguments[0]
          if (
            calleeName(node) === 'createHash' && alg && alg.type === 'Literal' &&
            typeof alg.value === 'string' && /^(md4|md5|sha1|sha-1|ripemd160)$/i.test(alg.value) &&
            !namesAround(node).some((n) => NOT_SECURITY.test(n))
          ) {
            context.report({ node, message: 'Weak hash' })
          }
        },
      }
    }),
    // HTML from values: innerHTML = x, document.write(x), insertAdjacentHTML(_, x),
    // dangerouslySetInnerHTML={{ __html: x }} (info: fine when x is already escaped). Not for a
    // literal, a constant, a sanitizer's or escaper's output, the element's own content, an
    // imported .svg, text built only from such parts (html-safe.mjs), or a <style> element.
    'html-from-values': rule((context) => {
      const { safe, styleElement } = makeHtmlSafe(context, makeResolver(context))
      return {
        AssignmentExpression(node) {
          const l = node.left
          if (
            l.type === 'MemberExpression' && !l.computed && ['innerHTML', 'outerHTML'].includes(l.property.name) &&
            !safe(node.right, l.object) && !styleElement(l.object)
          ) {
            context.report({ node, message: 'HTML set from a value' })
          }
        },
        CallExpression(node) {
          const name = calleeName(node)
          const args = node.arguments
          if (
            ((['write', 'writeln'].includes(name) && node.callee.object?.name === 'document' && args.length && !safe(args[0])) ||
              (name === 'insertAdjacentHTML' && args.length > 1 && !safe(args[1])))
          ) {
            context.report({ node, message: 'HTML written from a value' })
          }
        },
        JSXAttribute(node) {
          if (node.name.name !== 'dangerouslySetInnerHTML') return
          const expr = node.value?.expression
          const html = expr?.type === 'ObjectExpression'
            ? expr.properties.find((p) => p.type === 'Property' && (p.key.name ?? p.key.value) === '__html')
            : null
          if (!html || !safe(html.value)) context.report({ node, message: 'HTML set from a value' })
        },
      }
    }),
    // A regex some input can hold up for a very long time: a repeated part that matches one text
    // in two ways, like (a+)+ (slow-regex.mjs). One we can't read is left to
    // security/detect-unsafe-regex, whose other results are dropped.
    'slow-regex': rule((context) => {
      const check = (node, source, flags) => {
        let slow
        try {
          slow = slowRegex(source, flags)
        } catch {
          context.report({ node, message: `${KEEP}security/detect-unsafe-regex` })
          return
        }
        if (slow) context.report({ node, message: 'Regex that can take exponential time' })
      }
      const text = (arg) => {
        const node = arg && unwrap(arg)
        if (node?.type === 'Literal' && typeof node.value === 'string') return node.value
        if (node?.type === 'TemplateLiteral' && !node.expressions.length) return node.quasis[0].value.cooked
        return null
      }
      const call = (node) => {
        if (node.callee.type !== 'Identifier' || node.callee.name !== 'RegExp') return
        const source = text(node.arguments[0])
        if (typeof source === 'string') check(node, source, text(node.arguments[1]) ?? '')
      }
      return {
        Literal(node) {
          if (node.regex) check(node, node.regex.pattern, node.regex.flags)
        },
        NewExpression: call,
        CallExpression: call,
      }
    }),
  },
}

