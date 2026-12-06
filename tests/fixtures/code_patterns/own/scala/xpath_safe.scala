// Sample for own-scala-xpath: must not be caught. Fixed query text, the value handed over as an
// XPath variable, and a number pasted in.
package controllers

import javax.xml.namespace.QName
import javax.xml.xpath.{XPathFactory, XPathVariableResolver}

import play.api.mvc._
import play.libs.XPath

class SafeAccountsController(cc: ControllerComponents) extends AbstractController(cc) {

  def check(user: String) = Action {
    val xpath = XPathFactory.newInstance().newXPath()
    xpath.setXPathVariableResolver(new XPathVariableResolver {
      def resolveVariable(name: QName): AnyRef = user
    })
    Ok(xpath.evaluate("//user[name/text()=$user]/role", Accounts.source))
  }

  def nth(page: Int) = Action {
    Ok(XPath.selectText(s"//user[$page]/name", Accounts.document))
  }
}
