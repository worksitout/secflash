// Decides whether a JavaScript regex can take exponential time on some input: it is read into a
// small automaton and checked for a repeated part that can match one text in two ways (nested or
// overlapping repetition, like (a+)+ or (\w+(-\w+)*\.)+ where "-" is also in \w) with something
// after it that can still fail. Linear patterns pass; one it can't read throws, and the caller
// then falls back to the cruder star-height check.
// Uses: nothing. Used by: sf-rules.mjs (sf/slow-regex).

const MAX_POSITIONS = 300 // character places after unrolling {n,m}; more is "can't tell"
const MAX_LOOP = 120 // places inside one loop that are compared pair by pair
const SAMPLES = [0xa0, 0xe9, 0x3a9, 0x2028, 0x4e00, 0xfeff, 0x1f600]
const WORD = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95
const DIGIT = (c) => c >= 48 && c <= 57
const SPACE = (c) => (c >= 9 && c <= 13) || c === 32 || c === 0xa0 || c === 0x2028 || c === 0x2029 || c === 0xfeff
const ANY = () => true
const NEWLINE = (c) => c === 10 || c === 13 || c === 0x2028 || c === 0x2029
const ESCAPES = { d: DIGIT, w: WORD, s: SPACE, D: (c) => !DIGIT(c), W: (c) => !WORD(c), S: (c) => !SPACE(c) }
const CONTROL = { t: 9, n: 10, v: 11, f: 12, r: 13, 0: 0 }

class Unreadable extends Error {}

// pattern text -> tree of { t: 'alt' | 'seq' | 'rep' | 'set' | 'cond' | 'look' }.
function parse(source, flags) {
  if (flags.includes('v')) throw new Unreadable('v flag')
  const fold = flags.includes('i')
  const mentioned = new Set()
  const subs = [] // lookaround bodies: checked on their own
  let i = 0
  const peek = () => source[i]
  const eat = (text) => (source.startsWith(text, i) ? ((i += text.length), true) : false)
  const one = (code) => {
    mentioned.add(code)
    if (!fold) return (c) => c === code
    const text = String.fromCodePoint(code)
    const lower = text.toLowerCase().codePointAt(0)
    const upper = text.toUpperCase().codePointAt(0)
    mentioned.add(lower).add(upper)
    return (c) => c === code || c === lower || c === upper
  }
  const range = (from, to) => {
    for (const c of [from, to, from - 1, to + 1]) if (c >= 0) mentioned.add(c)
    if (!fold) return (c) => c >= from && c <= to
    return (c) => {
      const text = String.fromCodePoint(c)
      return [c, text.toLowerCase().codePointAt(0), text.toUpperCase().codePointAt(0)].some(
        (x) => x >= from && x <= to,
      )
    }
  }
  const hex = (digits) => {
    const text = source.slice(i, i + digits)
    if (!/^[0-9a-fA-F]+$/.test(text) || text.length !== digits) return null
    i += digits
    return parseInt(text, 16)
  }

  // After a backslash: a code point, or a class test. inClass: \b is backspace there.
  function escape(inClass) {
    const c = source[i++]
    if (c === undefined) throw new Unreadable('trailing backslash')
    if (ESCAPES[c]) return { test: ESCAPES[c] }
    if (c === 'p' || c === 'P') {
      if (peek() === '{') {
        const end = source.indexOf('}', i)
        if (end < 0) throw new Unreadable('property')
        i = end + 1
        return { test: ANY } // which characters a Unicode property holds isn't known here
      }
      return { code: c.codePointAt(0) }
    }
    if (c === 'x') return { code: hex(2) ?? 120 }
    if (c === 'u') {
      if (peek() === '{') {
        const end = source.indexOf('}', i)
        const code = parseInt(source.slice(i + 1, end), 16)
        if (end < 0 || Number.isNaN(code)) throw new Unreadable('unicode escape')
        i = end + 1
        return { code }
      }
      return { code: hex(4) ?? 117 }
    }
    if (c === 'c' && /[A-Za-z]/.test(peek() ?? '')) return { code: source[i++].toUpperCase().charCodeAt(0) - 64 }
    if (c === 'b' && inClass) return { code: 8 }
    if (c in CONTROL && !(c === '0' && /\d/.test(peek() ?? ''))) return { code: CONTROL[c] }
    const cp = source.codePointAt(i - 1)
    if (cp > 0xffff) i++
    return { code: cp }
  }

  function charClass() {
    const negate = eat('^')
    const tests = []
    while (i < source.length && peek() !== ']') {
      let lo
      if (eat('\\')) lo = escape(true)
      else {
        const cp = source.codePointAt(i)
        i += cp > 0xffff ? 2 : 1
        lo = { code: cp }
      }
      if (lo.code !== undefined && peek() === '-' && source[i + 1] !== ']' && i + 1 < source.length) {
        const save = i
        i++
        let hi
        if (eat('\\')) hi = escape(true)
        else {
          const cp = source.codePointAt(i)
          i += cp > 0xffff ? 2 : 1
          hi = { code: cp }
        }
        if (hi.code !== undefined && hi.code >= lo.code) {
          tests.push(range(lo.code, hi.code))
          continue
        }
        i = save // "\w-x" and the like: the dash is a plain character
      }
      tests.push(lo.test ?? one(lo.code))
    }
    if (!eat(']')) throw new Unreadable('class not closed')
    const inside = (c) => tests.some((t) => t(c))
    return { t: 'set', test: negate ? (c) => !inside(c) : inside }
  }

  function quantifier() {
    if (eat('*')) return [0, Infinity]
    if (eat('+')) return [1, Infinity]
    if (eat('?')) return [0, 1]
    const found = /^\{(\d+)(?:(,)(\d*))?\}/.exec(source.slice(i))
    if (!found) return null
    i += found[0].length
    const min = Number(found[1])
    return [min, found[2] ? (found[3] === '' ? Infinity : Number(found[3])) : min]
  }

  function atom() {
    const c = source[i]
    if (c === '(') {
      i++
      let look = false
      if (eat('?')) {
        if (eat('=') || eat('!') || eat('<=') || eat('<!')) look = true
        else if (eat('<')) {
          const end = source.indexOf('>', i)
          if (end < 0) throw new Unreadable('group name')
          i = end + 1
        } else {
          const end = source.indexOf(':', i) // (?: and (?i-m:
          if (end < 0 || !/^[a-z-]*$/.test(source.slice(i, end))) throw new Unreadable('group')
          i = end + 1
        }
      }
      const inner = alternation()
      if (!eat(')')) throw new Unreadable('group not closed')
      if (!look) return inner
      subs.push(inner)
      return { t: 'look' }
    }
    if (c === '[') {
      i++
      return charClass()
    }
    if (c === '.') {
      i++
      return { t: 'set', test: flags.includes('s') ? ANY : (x) => !NEWLINE(x) }
    }
    if (c === '^' || c === '$') {
      i++
      return { t: 'cond' }
    }
    if (c === '\\') {
      i++
      const next = peek()
      if (next === 'b' || next === 'B') {
        i++
        return { t: 'cond' }
      }
      if (/[1-9]/.test(next ?? '') || next === 'k') {
        // A back-reference repeats whatever its group matched: any text, as far as we know.
        if (next === 'k') {
          const end = source.indexOf('>', i)
          if (source[i + 1] !== '<' || end < 0) throw new Unreadable('named reference')
          i = end + 1
        } else while (/\d/.test(peek() ?? '')) i++
        return { t: 'rep', min: 0, max: Infinity, item: { t: 'set', test: ANY } }
      }
      const got = escape(false)
      return { t: 'set', test: got.test ?? one(got.code) }
    }
    if (c === '*' || c === '+' || c === '?') throw new Unreadable('nothing to repeat')
    const cp = source.codePointAt(i)
    i += cp > 0xffff ? 2 : 1
    return { t: 'set', test: one(cp) }
  }

  function sequence() {
    const items = []
    while (i < source.length && peek() !== '|' && peek() !== ')') {
      let item = atom()
      for (let q = quantifier(); q; q = quantifier()) {
        eat('?') // lazy: the same texts match, in another order
        item = { t: 'rep', min: q[0], max: q[1], item }
      }
      items.push(item)
    }
    return { t: 'seq', items }
  }

  function alternation() {
    const items = [sequence()]
    while (eat('|')) items.push(sequence())
    return items.length === 1 ? items[0] : { t: 'alt', items }
  }

  const tree = alternation()
  if (i < source.length) throw new Unreadable('unbalanced')
  return { trees: [tree, ...subs], alphabet: [...Array(128).keys(), ...SAMPLES, ...mentioned] }
}

// The tree as an automaton: `places` are the single characters to match (from state, to state,
// which sample characters fit), `free` the moves between states that read nothing. A free move
// through ^, $, \b or a lookaround is conditional: it can fail.
function build(tree, alphabet) {
  const free = [[]]
  const places = []
  const state = () => free.push([]) - 1
  const move = (from, to, conditional = false) => free[from].push({ to, conditional })

  function walk(node, from) {
    switch (node.t) {
      case 'seq':
        return node.items.reduce((at, item) => walk(item, at), from)
      case 'alt': {
        const end = state()
        for (const item of node.items) {
          const start = state()
          move(from, start)
          move(walk(item, start), end)
        }
        return end
      }
      case 'set': {
        if (places.length >= MAX_POSITIONS) throw new Unreadable('too large')
        const to = state()
        const fits = new Uint8Array(alphabet.length)
        alphabet.forEach((c, n) => (fits[n] = node.test(c) ? 1 : 0))
        places.push({ from, to, fits })
        return to
      }
      case 'cond':
      case 'look': {
        const to = state()
        move(from, to, true)
        return to
      }
      default: {
        // X{n,m}: at most two copies that must match, then a loop when there is no upper limit,
        // or up to two optional copies. Enough to keep "one text, two ways" as it is.
        const { min, max, item } = node
        let at = from
        const must = Math.min(min, 2)
        const loops = max === Infinity
        for (let n = 0; n < (loops && must > 0 ? must - 1 : must); n++) at = walk(item, at)
        if (loops) {
          const entry = state()
          move(at, entry)
          const end = walk(item, entry)
          const exit = state()
          move(end, entry)
          move(end, exit)
          if (min === 0) move(at, exit)
          return exit
        }
        let open = Math.min(max - min, 2)
        if (open <= 0) return at
        const exit = state()
        const skip = []
        while (open-- > 0) {
          skip.push(at)
          at = walk(item, at)
        }
        for (const s of skip) move(s, exit)
        move(at, exit)
        return exit
      }
    }
  }

  const accept = walk(tree, 0)
  return { free, places, accept }
}

// For each place: how many ways (0, 1, 2 = more) lead on to each next place without reading a
// character, and whether the match can end right after it with nothing left that could fail.
function follow({ free, places, accept }) {
  const starts = new Map() // state -> places that start there
  places.forEach((p, n) => starts.set(p.from, [...(starts.get(p.from) ?? []), n]))
  return places.map((place) => {
    // Depth-first from the state after the place; a move back onto the path is an empty loop,
    // which a regex engine doesn't take.
    const order = []
    const seen = new Set()
    const onPath = new Set()
    const back = new Set()
    const stack = [[place.to, 0]]
    seen.add(place.to)
    onPath.add(place.to)
    while (stack.length) {
      const top = stack[stack.length - 1]
      const edges = free[top[0]]
      if (top[1] < edges.length) {
        const { to } = edges[top[1]++]
        if (onPath.has(to)) back.add(`${top[0]}>${to}`)
        else if (!seen.has(to)) {
          seen.add(to)
          onPath.add(to)
          stack.push([to, 0])
        }
      } else {
        onPath.delete(top[0])
        order.push(top[0])
        stack.pop()
      }
    }
    const ways = new Map([[place.to, 1]])
    const sure = new Set([place.to]) // reached without a conditional move
    for (const s of order.reverse()) {
      for (const { to, conditional } of free[s]) {
        if (back.has(`${s}>${to}`)) continue
        ways.set(to, Math.min(2, (ways.get(to) ?? 0) + ways.get(s)))
        if (sure.has(s) && !conditional) sure.add(to)
      }
    }
    const next = new Map()
    for (const [s, n] of ways) for (const q of starts.get(s) ?? []) next.set(q, n)
    return { next, final: sure.has(accept) }
  })
}

// Strongly connected groups of a graph given as node count and a successor function.
function groups(count, successors) {
  const index = new Int32Array(count).fill(-1)
  const low = new Int32Array(count)
  const group = new Int32Array(count).fill(-1)
  const on = new Uint8Array(count)
  const path = []
  let counter = 0
  let found = 0
  for (let root = 0; root < count; root++) {
    if (index[root] >= 0) continue
    const work = [[root, successors(root), 0]]
    index[root] = low[root] = counter++
    path.push(root)
    on[root] = 1
    while (work.length) {
      const frame = work[work.length - 1]
      const [v, out] = frame
      if (frame[2] < out.length) {
        const w = out[frame[2]++]
        if (index[w] < 0) {
          index[w] = low[w] = counter++
          path.push(w)
          on[w] = 1
          work.push([w, successors(w), 0])
        } else if (on[w]) low[v] = Math.min(low[v], index[w])
      } else {
        work.pop()
        if (work.length) {
          const parent = work[work.length - 1][0]
          low[parent] = Math.min(low[parent], low[v])
        }
        if (low[v] === index[v]) {
          let w
          do {
            w = path.pop()
            on[w] = 0
            group[w] = found
          } while (w !== v)
          found++
        }
      }
    }
  }
  return group
}

function overlap(a, b) {
  for (let n = 0; n < a.length; n++) if (a[n] && b[n]) return true
  return false
}

function explodes(tree, alphabet) {
  const machine = build(tree, alphabet)
  const { places } = machine
  const info = follow(machine)
  const count = places.length
  const loop = groups(count, (p) => [...info[p].next.keys()])
  const members = new Map()
  for (let p = 0; p < count; p++) members.set(loop[p], [...(members.get(loop[p]) ?? []), p])
  for (const inside of members.values()) {
    const cyclic = inside.length > 1 || info[inside[0]].next.has(inside[0])
    if (!cyclic) continue
    // Nothing after the loop can fail: the first way through it matches, no backtracking.
    if (inside.every((p) => info[p].final)) continue
    // Two ways from one place to the next, inside a loop: (a+)+.
    if (inside.some((p) => [...info[p].next].some(([q, n]) => n > 1 && loop[q] === loop[p]))) return true
    if (inside.length > MAX_LOOP) throw new Unreadable('loop too large')
    // Two different places that can read the same text side by side and come back together.
    const size = inside.length
    const fits = (a, b) => overlap(places[inside[a]].fits, places[inside[b]].fits)
    const local = new Map(inside.map((p, n) => [p, n]))
    const out = inside.map((p) => [...info[p].next.keys()].filter((q) => local.has(q)).map((q) => local.get(q)))
    const pairs = groups(size * size, (node) => {
      const a = Math.floor(node / size)
      const b = node % size
      if (!fits(a, b)) return []
      const result = []
      for (const x of out[a]) for (const y of out[b]) if (fits(x, y)) result.push(x * size + y)
      return result
    })
    const diagonal = new Set()
    for (let a = 0; a < size; a++) diagonal.add(pairs[a * size + a])
    for (let a = 0; a < size; a++) {
      for (let b = 0; b < size; b++) {
        if (a !== b && fits(a, b) && diagonal.has(pairs[a * size + b])) return true
      }
    }
  }
  return false
}

// true: some input makes it take exponential time. false: it can't. Throws when it can't tell
// (syntax it doesn't read, or a pattern too large to check).
export function slowRegex(source, flags = '') {
  const { trees, alphabet } = parse(source, flags)
  return trees.some((tree) => explodes(tree, alphabet))
}
