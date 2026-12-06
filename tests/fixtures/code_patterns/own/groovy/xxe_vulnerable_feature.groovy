// Sample for own-groovy-xxe: must be caught on the marked line. The DOCTYPE refusal switched off
// on Groovy's parser.
import groovy.xml.XmlParser

class OrderImport {
    def read(String body) {
        def parser = new XmlParser()
        parser.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false) // expect: own-groovy-xxe
        parser.parseText(body)
    }
}
