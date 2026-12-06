// Sample for own-scala-xpath: must be caught on the marked lines. A value pasted into the text
// of an XPath query.
package controllers

import javax.xml.xpath.XPathFactory

import play.api.mvc._
import play.libs.XPath

class AccountsController(cc: ControllerComponents) extends AbstractController(cc) {

  def check(user: String) = Action {
    val query = s"//user[name/text()='$user']/role"
    Ok(XPath.selectText(query, Accounts.document)) // expect: own-scala-xpath
  }

  def find(name: String) = Action {
    val xpath = XPathFactory.newInstance().newXPath()
    Ok(xpath.evaluate("//user[@name='" + name + "']", Accounts.source)) // expect: own-scala-xpath
  }
}
