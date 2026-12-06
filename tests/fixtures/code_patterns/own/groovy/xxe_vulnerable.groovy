// Sample for own-groovy-xxe: must be caught on the marked lines. Groovy's slurper told to accept
// a DOCTYPE, and a JAXP factory used as it comes, both reading XML a client sent.
import groovy.xml.XmlSlurper
import javax.xml.parsers.DocumentBuilderFactory

class FeedService {
    def titles(String body) {
        def slurper = new XmlSlurper(false, false, true) // expect: own-groovy-xxe
        slurper.parseText(body).channel.item.title*.text()
    }

    def document(InputStream input) {
        def factory = DocumentBuilderFactory.newInstance() // expect: own-groovy-xxe
        factory.newDocumentBuilder().parse(input)
    }
}
