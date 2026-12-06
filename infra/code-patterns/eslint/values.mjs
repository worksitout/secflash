// What a value in one JS/TS file is made of, as far as that file shows: constants, numbers,
// variables with a readable definition, parameters of a file-local function (from its call sites),
// a prop of a file-local component (from where it is used), placeholder lists and SQL helper calls.
// The sf rules use it to leave out SQL, shell commands and HTML built only from such parts;
// anything it can't follow counts as a value from outside.
// Uses: the ESLint rule context (scopes, the syntax tree). Used by: sf-rules.mjs, html-safe.mjs.

const UPPER = /^[A-Z][A-Z0-9_]*$/
const MAX_DEPTH = 6
const WRAPPERS = new Set([
  'TSAsExpression', 'TSNonNullExpression', 'TSSatisfiesExpression', 'TSTypeAssertion', 'ChainExpression',
])
const NUMBER_CALLS = new Set(['Number', 'parseInt', 'parseFloat', 'BigInt'])
const NUMBER_METHODS = new Set(['toFixed', 'getTime', 'valueOf', 'indexOf', 'now'])
// Functions that return SQL text or a bind marker, by name: param('id', 'UUID'), getDateSQL(...),
// db.sqlHourOffset(), placeholders(n), quoteIdent(name), escapeId(name).
const SQL_HELPER = /sql|placeholder|^params?$|^bind|quote(d)?ident|escapeid|^ident(ifier)?$|(clause|fragment|where|conditions?)$/i
// Variables that hold a piece of SQL built somewhere else: filterQuery, whereClause, joinSql.
const FRAGMENT = /(query|sql|clause|fragment|statements?|conditions?|where|filters?|joins?|cte)$/i
const BARE_FRAGMENT = /^(query|sql|q|where|filters?|statements?|conditions?|joins?|clause|fragment|cte)$/i
const REQUESTISH = /\b(req|request|ctx|context)\b\s*[.[?]|\.(body|query|params|headers|cookies)\b|searchParams|formData/
// What the text before an interpolation says it is: a value, a name, or a piece of SQL.
const VALUE_BEFORE = /(=|<|>|,|\blike|\bilike|\bin\s*\(|\bvalues\s*\(|\blimit|\boffset|\bbetween)$/i
const NAME_BEFORE = /(\bfrom|\bjoin|\binto|\bupdate|\btable|\bby|\bselect|\.|\bas|\bset|\bdesc|\basc)$/i
export const DYN = ' x ' // stands in for an interpolated value when matching the text around it

export function calleeName(node) {
  const c = node.callee
  if (!c) return ''
  if (c.type === 'Identifier') return c.name
  if (c.type === 'MemberExpression' && !c.computed && c.property.type === 'Identifier') {
    return c.property.name
  }
  return ''
}

export function unwrap(node) {
  while (node && (WRAPPERS.has(node.type) || node.type === 'AwaitExpression')) {
    node = node.type === 'AwaitExpression' ? node.argument : node.expression
  }
  return node
}

export function isStatic(node) {
  if (!node) return true
  if (node.type === 'Literal') return true
  if (node.type === 'TemplateLiteral') return node.expressions.length === 0
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    return isStatic(node.left) && isStatic(node.right)
  }
  return false
}

// A number or a boolean, whatever went in: +x, Number(x), a.length, x * 2, i++.
function isNumber(node) {
  switch (node.type) {
    case 'Literal':
      return typeof node.value !== 'string'
    case 'UnaryExpression':
    case 'UpdateExpression':
      return true
    case 'BinaryExpression':
      return node.operator !== '+' || (isNumber(unwrap(node.left)) && isNumber(unwrap(node.right)))
    case 'MemberExpression':
      return !node.computed && node.property.name === 'length'
    case 'CallExpression': {
      const c = node.callee
      if (c.type === 'Identifier') return NUMBER_CALLS.has(c.name)
      return (
        c.type === 'MemberExpression' && !c.computed &&
        (c.object.name === 'Math' || NUMBER_METHODS.has(c.property.name))
      )
    }
    default:
      return false
  }
}

// a.B_C, or anything under an UPPER_CASE object (EVENT_TYPE.click): a constant by convention.
function constantMember(node) {
  if (node.computed || node.property.type !== 'Identifier') return false
  if (UPPER.test(node.property.name)) return true
  let root = node.object
  while (root.type === 'MemberExpression' && !root.computed) root = root.object
  return root.type === 'Identifier' && UPPER.test(root.name)
}

// The pieces of a string built with + or a template literal, in order: { text } or { node }.
// null for a tagged template (sql`...` binds its values).
export function stringParts(node) {
  if (node.type === 'TemplateLiteral') {
    if (node.parent && node.parent.type === 'TaggedTemplateExpression') return null
    const parts = []
    node.quasis.forEach((q, n) => {
      parts.push({ text: q.value.cooked ?? q.value.raw })
      if (n < node.expressions.length) parts.push({ node: node.expressions[n] })
    })
    return parts
  }
  if (node.type !== 'BinaryExpression' || node.operator !== '+') return null
  const parts = []
  const walk = (n) => {
    if (n.type === 'BinaryExpression' && n.operator === '+') {
      walk(n.left)
      walk(n.right)
    } else if (n.type === 'Literal') parts.push({ text: String(n.value), literal: typeof n.value === 'string' })
    else if (n.type === 'TemplateLiteral' && n.parent.type !== 'TaggedTemplateExpression') {
      parts.push(...stringParts(n).map((p) => ({ ...p, literal: true })))
    } else parts.push({ node: n })
  }
  walk(node)
  return parts
}

// The text of a string built with + or a template literal, interpolations replaced by DYN, and
// whether any part of it is not a constant. null when it is not a string-building expression.
export function builtString(node) {
  const parts = stringParts(node)
  if (!parts) return null
  if (node.type === 'BinaryExpression' && !parts.some((p) => p.literal)) return null
  return { text: parts.map((p) => p.text ?? DYN).join(''), dynamic: parts.some((p) => p.node), parts }
}

export function makeResolver(context) {
  const sourceCode = context.sourceCode
  const busy = new Set()
  let memberUse = null // property name -> { calls: [CallExpression], other: true when read otherwise }

  function variableOf(id) {
    for (let scope = sourceCode.getScope(id); scope; scope = scope.upper) {
      const found = scope.set.get(id.name)
      if (found) return found
    }
    return null
  }

  function memberUses() {
    if (memberUse) return memberUse
    memberUse = new Map()
    const keys = sourceCode.visitorKeys
    const visit = (node) => {
      if (node.type === 'MemberExpression' && !node.computed) {
        const use = memberUse.get(node.property.name) ?? { calls: [], other: false }
        memberUse.set(node.property.name, use)
        if (node.parent.type === 'CallExpression' && node.parent.callee === node) use.calls.push(node.parent)
        else use.other = true
      }
      for (const key of keys[node.type] ?? []) {
        const child = node[key]
        if (Array.isArray(child)) child.forEach((c) => c && typeof c.type === 'string' && visit(c))
        else if (child && typeof child.type === 'string') visit(child)
      }
    }
    visit(sourceCode.ast)
    return memberUse
  }

  // Every place a named function is used, or null when other files can use it too (exported) or
  // it has no name of its own.
  function usesOf(fn) {
    const parent = fn.parent
    let holder = null
    if (fn.type === 'FunctionDeclaration') holder = fn
    else if (parent.type === 'VariableDeclarator' && parent.id.type === 'Identifier' && parent.init === fn) {
      holder = parent
    }
    if (!holder) return null
    for (let up = holder.parent; up; up = up.parent) {
      if (up.type.startsWith('Export')) return null
      if (up.type !== 'VariableDeclaration') break
    }
    const declared = sourceCode.getDeclaredVariables(holder).find((v) => v.name === holder.id.name)
    if (!declared) return null
    const uses = declared.references
      .filter((ref) => !ref.init && !declared.identifiers.includes(ref.identifier))
      .map((ref) => ref.identifier)
    return uses.length ? uses : null
  }

  // Every call of a function only this file can reach, or null when others can call it too
  // (exported, passed around, a public method).
  function callsOf(fn) {
    const parent = fn.parent
    if (parent.type === 'MethodDefinition' && parent.kind === 'method' && !parent.computed) {
      const hidden = parent.accessibility === 'private' || parent.key.type === 'PrivateIdentifier'
      const use = hidden ? memberUses().get(parent.key.name) : null
      return use && !use.other && use.calls.length ? use.calls : null
    }
    const uses = usesOf(fn)
    if (!uses || uses.some((id) => id.parent.type !== 'CallExpression' || id.parent.callee !== id)) return null
    return uses.map((id) => id.parent)
  }

  // What a component only this file uses is given for one prop: ({ html }) => ... with every use
  // written as <Name html={value} />. null when it is used any other way, or its props are spread.
  function propValues(fn, id) {
    const props = fn.params.length === 1 && fn.params[0].type === 'ObjectPattern' ? fn.params[0].properties : []
    const prop = props.find(
      (p) => p.type === 'Property' && !p.computed && p.key.type === 'Identifier' &&
        (p.value === id || (p.value.type === 'AssignmentPattern' && p.value.left === id)),
    )
    const uses = prop ? usesOf(fn) : null
    if (!uses) return null
    const values = prop.value.type === 'AssignmentPattern' ? [prop.value.right] : []
    for (const use of uses) {
      const tag = use.parent
      if (use.type !== 'JSXIdentifier' || tag.type !== 'JSXOpeningElement' || tag.name !== use) return null
      if (tag.attributes.some((a) => a.type !== 'JSXAttribute')) return null
      const given = tag.attributes.find((a) => a.name.name === prop.key.name)?.value
      if (!given) continue // not passed, or passed as a bare flag
      const value = given.type === 'JSXExpressionContainer' ? given.expression : given
      if (value.type === 'JSXEmptyExpression') return null
      values.push(value)
    }
    return values.length ? values : null
  }

  // `x = <value>` as the statement right before the one `id` is in: what x holds there.
  function assignedJustBefore(id) {
    let node = id
    while (node.parent && !Array.isArray(node.parent.body)) node = node.parent
    const body = node.parent?.body
    const before = body?.[body.indexOf(node) - 1]
    const e = before?.type === 'ExpressionStatement' ? before.expression : null
    if (e?.type === 'AssignmentExpression' && e.operator === '=' && e.left.type === 'Identifier' && e.left.name === id.name) {
      return e.right
    }
    return null
  }

  // What a variable can hold: { values: [expressions] } when this file shows all of it, else
  // { from: node | null } with the expression it is taken out of, if any (a destructured call
  // result, an import, a parameter others can pass).
  function holds(id) {
    const direct = assignedJustBefore(id)
    if (direct) return { values: [direct] }
    const found = variableOf(id)
    if (!found || found.defs.length !== 1) return { from: null }
    const def = found.defs[0]
    const values = []
    if (def.type === 'Variable') {
      const declarator = def.node
      if (declarator.id.type !== 'Identifier') return { from: declarator.init ?? null }
      const loop = declarator.parent.parent
      if (loop.type === 'ForOfStatement' && loop.left === declarator.parent) {
        let list = unwrap(loop.right)
        if (list.type === 'Identifier') {
          const inner = holds(list)
          list = inner.values?.length === 1 ? unwrap(inner.values[0]) : list
        }
        if (list.type !== 'ArrayExpression' || list.elements.some((e) => !e || e.type === 'SpreadElement')) {
          return { from: loop.right }
        }
        values.push(...list.elements)
      } else if (loop.type === 'ForInStatement' || loop.type === 'ForOfStatement') return { from: loop.right }
      else if (declarator.init) values.push(declarator.init)
    } else if (def.type === 'Parameter') {
      const fn = def.node
      let index = fn.params.indexOf(def.name)
      if (index < 0) {
        index = fn.params.findIndex((p) => p.type === 'AssignmentPattern' && p.left === def.name)
        if (index < 0) {
          const given = propValues(fn, def.name)
          return given ? { values: given } : { from: null }
        }
        values.push(fn.params[index].right)
      }
      const calls = callsOf(fn)
      if (!calls) return { from: null }
      for (const call of calls) {
        const args = call.arguments
        if (args.slice(0, index + 1).some((a) => a.type === 'SpreadElement')) return { from: null }
        if (args[index]) values.push(args[index])
      }
    } else return { from: null }
    for (const ref of found.references) {
      if (ref.isWrite() && !ref.init && ref.writeExpr) values.push(ref.writeExpr)
    }
    return values.length ? { values } : { from: null }
  }

  // True when everything the value is made of passes: string building, choices and variables
  // with a readable definition are opened up; `leaf` judges a node first (true, false, or
  // undefined to go on), and what can't be opened fails.
  function every(node, leaf, depth = 0) {
    node = unwrap(node)
    if (!node || depth > MAX_DEPTH) return false
    if (isStatic(node) || isNumber(node)) return true
    const verdict = leaf(node, depth)
    if (verdict !== undefined) return verdict
    const next = (n) => every(n, leaf, depth + 1)
    switch (node.type) {
      case 'TemplateLiteral':
        return node.parent.type !== 'TaggedTemplateExpression' && node.expressions.every(next)
      case 'BinaryExpression':
        return node.operator === '+' && next(node.left) && next(node.right)
      case 'ConditionalExpression':
        return next(node.consequent) && next(node.alternate)
      case 'LogicalExpression':
        // a && b gives b, or a when a is empty, zero or missing: harmless text.
        return (node.operator === '&&' || next(node.left)) && next(node.right)
      case 'Identifier': {
        const key = variableOf(node) ?? node.name
        if (busy.has(key)) return false
        const held = holds(node)
        if (!held.values) return UPPER.test(node.name)
        busy.add(key)
        try {
          return held.values.every(next)
        } finally {
          busy.delete(key)
        }
      }
      case 'MemberExpression':
        return constantMember(node)
      default:
        return false
    }
  }

  // Constants and numbers only.
  const fixed = (node) => every(node, () => undefined)

  // "?, ?, ?" or "$1, $2": ids.map(() => '?').join(','), Array(n).fill('?').join(), '?,'.repeat(n).
  function placeholderList(node) {
    if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return false
    const name = calleeName(node)
    const target = unwrap(node.callee.object)
    if (name === 'repeat') return isStatic(target)
    if (name !== 'join' || target.type !== 'CallExpression') return false
    const inner = calleeName(target)
    if (inner === 'fill') return target.arguments.length > 0 && isStatic(target.arguments[0])
    const fn = inner === 'map' ? target.arguments[0] : inner === 'from' ? target.arguments[1] : null
    if (!fn || !['ArrowFunctionExpression', 'FunctionExpression'].includes(fn.type)) return false
    let body = fn.body
    if (body.type === 'BlockStatement') {
      if (body.body.length !== 1 || body.body[0].type !== 'ReturnStatement') return false
      body = body.body[0].argument
    }
    // Only the position may be used: (_, i) => `$${i + 1}`.
    const position = fn.params[1]?.type === 'Identifier' ? fn.params[1].name : null
    return every(body, (n) => (n.type === 'Identifier' && n.name === position ? true : undefined))
  }

  function sqlHelper(node) {
    if (node.type === 'TaggedTemplateExpression') {
      const tag = node.tag.type === 'MemberExpression' ? node.tag.property.name : node.tag.name
      return /sql/i.test(tag ?? '')
    }
    return node.type === 'CallExpression' && SQL_HELPER.test(calleeName(node))
  }

  function place(before) {
    const text = before.trimEnd()
    if ((text.split("'").length - 1) % 2 || (text.split('"').length - 1) % 2) return 'value'
    if ((text.split('`').length - 1) % 2 || NAME_BEFORE.test(text)) return 'name'
    return VALUE_BEFORE.test(text) ? 'value' : 'fragment'
  }

  // A piece of SQL built somewhere this file doesn't show, going by its name and where it sits.
  function fragment(name, before, from) {
    if (!name || !FRAGMENT.test(name)) return false
    if (from && REQUESTISH.test(sourceCode.getText(from))) return false
    const text = before.trimEnd()
    return !BARE_FRAGMENT.test(name) || text === '' || text.endsWith('(')
  }

  // Whether one interpolated part of SQL text is no value from outside: a constant, a number, a
  // list of bind markers, an SQL helper's output, text built in this file from such parts, or,
  // where a piece of SQL (not a value or a name) is expected, a variable named as one.
  function sqlPart(node, before, depth = 0) {
    const where = place(before)
    return every(
      node,
      (n, at) => {
        if (placeholderList(n) || sqlHelper(n)) return true
        if (n.type === 'TemplateLiteral' || (n.type === 'BinaryExpression' && n.operator === '+')) {
          const parts = stringParts(n)
          return parts ? sqlText(parts, at + 1) : false
        }
        if (n.type === 'Identifier') {
          const held = holds(n)
          if (held.values || UPPER.test(n.name)) return undefined
          return where === 'fragment' && fragment(n.name, before, held.from)
        }
        if (n.type === 'MemberExpression' && !n.computed && !constantMember(n)) {
          return where === 'fragment' && fragment(n.property.name, before, n)
        }
        return undefined
      },
      depth,
    )
  }

  function sqlText(parts, depth = 0) {
    let before = ''
    for (const part of parts) {
      if (part.node && !sqlPart(part.node, before, depth)) return false
      before += part.text ?? DYN
    }
    return true
  }

  // The one value a variable is given in this file, or null.
  function initOf(id) {
    const held = holds(id)
    return held.values?.length === 1 ? unwrap(held.values[0]) : null
  }

  // A file of the repo imported as text: import icon from './close.svg'.
  function asset(id) {
    const def = variableOf(id)?.defs[0]
    if (def?.type !== 'ImportBinding' || def.node.type !== 'ImportDefaultSpecifier') return false
    return /\.svg(\?raw)?$/i.test(String(def.parent.source.value))
  }

  // Syntax this file doesn't expect must not stop the run: the value then counts as unknown,
  // and the finding is reported as before.
  const guarded = (fn) => (...args) => {
    try {
      return fn(...args)
    } catch {
      return false
    }
  }
  return {
    fixed: guarded(fixed), every: guarded(every), sqlText: guarded(sqlText),
    initOf: guarded(initOf), asset: guarded(asset),
  }
}
