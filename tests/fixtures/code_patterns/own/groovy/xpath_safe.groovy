// Sample for own-groovy-xpath: must not be caught. A fixed query, and a number pasted in.
import javax.xml.xpath.XPathFactory

class SafeAccountController {
    def roles() {
        def xpath = XPathFactory.newInstance().newXPath()
        def count = xpath.evaluate('count(//user)', Accounts.document)
        int page = params.int('page')
        def name = xpath.evaluate("//user[${page}]/name", Accounts.document)
        render(text: "$count $name", contentType: "text/plain")
    }
}
