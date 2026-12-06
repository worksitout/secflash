// Sample for own-groovy-xxe: must not be caught. Groovy's parsers as they come (a DOCTYPE is
// refused), and a JAXP factory that refuses one before it parses.
import groovy.xml.XmlSlurper
import javax.xml.parsers.DocumentBuilderFactory

class SafeFeedService {
    def titles(String body) {
        new XmlSlurper().parseText(body).channel.item.title*.text()
    }

    def document(InputStream input) {
        def factory = DocumentBuilderFactory.newInstance()
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
        factory.newDocumentBuilder().parse(input)
    }
}
