// Alert message text in the browser, the same rules as api/app/services/alert_texts.py: {name}
// placeholders filled in one pass ("{{" and "}}" write a brace), and what is wrong with a text in
// words before it is saved (the API checks again and has the last word).
// Uses: nothing. Used by: pages/alerts/MessageTexts.
const TOKEN = /\{\{|\}\}|\{([^{}]*)\}|[{}]/g
// eslint-disable-next-line no-control-regex -- control characters are what these look for
const TITLE_BAD = /[\x00-\x1f\x7f]/
// eslint-disable-next-line no-control-regex -- tabs and new lines are fine in a message
const MESSAGE_BAD = /[\x00-\x08\x0b-\x1f\x7f]/

type Piece = { text: string; name: boolean }

class LoneBrace extends Error {}

function pieces(text: string): Piece[] {
  const out: Piece[] = []
  let at = 0
  for (const m of text.matchAll(TOKEN)) {
    const start = m.index ?? 0
    if (start > at) out.push({ text: text.slice(at, start), name: false })
    const token = m[0]
    if (token === '{{' || token === '}}') out.push({ text: token[0], name: false })
    else if (token === '{' || token === '}') throw new LoneBrace(token)
    else out.push({ text: m[1] ?? '', name: true })
    at = start + token.length
  }
  if (at < text.length) out.push({ text: text.slice(at), name: false })
  return out
}

/** The text with each {name} replaced by its value; a text that can't be read stays as it is. */
export function fillText(text: string, values: Record<string, string>): string {
  try {
    return pieces(text)
      .map((p) => (p.name ? (values[p.text] ?? '') : p.text))
      .join('')
      .trim()
  } catch {
    return text
  }
}

export interface TextRules {
  placeholders: string[]
  required: string[]
  titleMax: number
  messageMax: number
}

/** What is wrong with a title and message, in words, or "". */
export function textProblem(title: string, message: string, rules: TextRules): string {
  if (!title.trim()) return "The title can't be empty."
  if (title.length > rules.titleMax)
    return `The title is ${title.length} characters; the most is ${rules.titleMax}.`
  if (message.length > rules.messageMax)
    return `The message is ${message.length} characters; the most is ${rules.messageMax}.`
  if (TITLE_BAD.test(title)) return 'The title must be one line.'
  if (MESSAGE_BAD.test(message)) return 'The message has a control character in it.'
  let used: string[]
  try {
    used = [...pieces(title), ...pieces(message)].filter((p) => p.name).map((p) => p.text)
  } catch (e) {
    const b = e instanceof LoneBrace ? e.message : '{'
    return `A single ${b} can't be saved. Write ${b}${b} for the brace itself.`
  }
  const unknown = used.find((n) => !rules.placeholders.includes(n))
  if (unknown !== undefined) {
    const known = rules.placeholders.map((n) => `{${n}}`).join(', ') || 'none'
    return `Unknown placeholder {${unknown}}. This message can use: ${known}.`
  }
  const dropped = rules.required.find((n) => !used.includes(n))
  if (dropped !== undefined) return `{${dropped}} must stay in the title or the message.`
  return ''
}
