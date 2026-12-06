// Sample for own-scala-xxe: must not be caught. The factory refuses a DOCTYPE before it parses,
// and a factory only made (never used to parse here) says nothing.
package controllers

import javax.xml.XMLConstants
import javax.xml.parsers.DocumentBuilderFactory

import play.api.mvc._

class SafeImportController(cc: ControllerComponents) extends AbstractController(cc) {

  private def factory = {
    val f = DocumentBuilderFactory.newInstance()
    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)
    f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")
    f
  }

  def importOrders = Action(parse.raw) { request =>
    val doc = factory.newDocumentBuilder().parse(request.body.asFile)
    Ok(doc.getDocumentElement.getTagName)
  }
}
