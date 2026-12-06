// Careful version: libxml2 with its defaults, which leave entities alone. XML_PARSE_NOENT is
// only named in this comment.
import { XmlDocument, ParseOption } from 'libxml2-wasm'

export function readInvoice (xml: string): string {
  const doc = XmlDocument.fromString(xml, { option: ParseOption.XML_PARSE_NONET })
  const text = doc.toString()
  doc.dispose()
  return text
}
