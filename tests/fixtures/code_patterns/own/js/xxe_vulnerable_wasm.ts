// Sample for own-js-xxe: libxml2 asked to replace entities and to load the DTD.
import { XmlDocument, ParseOption } from 'libxml2-wasm'

export function readInvoice (xml: string): string {
  const option = ParseOption.XML_PARSE_NOENT | ParseOption.XML_PARSE_DTDLOAD // expect: own-js-xxe
  const doc = XmlDocument.fromString(xml, { option })
  const text = doc.toString()
  doc.dispose()
  return text
}
