// Sample for own-groovy-xpath: must be caught on the marked line. A request value pasted into the
// text of an XPath query.
import javax.xml.xpath.XPathFactory

class AccountController {
    def check() {
        def xpath = XPathFactory.newInstance().newXPath()
        def role = xpath.evaluate("//user[name/text()='${params.user}']/role", Accounts.document) // expect: own-groovy-xpath
        render(text: role, contentType: "text/plain")
    }
}
