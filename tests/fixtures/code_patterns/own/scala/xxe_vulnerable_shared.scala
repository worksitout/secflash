// Sample for own-scala-xxe: must be caught on the marked line. A factory kept as a shared member
// that other files parse request bodies with, never hardened.
package xml

import javax.xml.parsers.SAXParserFactory

object Parsers {
  val saxFactory = SAXParserFactory.newInstance() // expect: own-scala-xxe
}
