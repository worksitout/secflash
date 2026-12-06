// Sample for own-scala-xxe: must be caught on the marked lines. JAXP factories used as they come
// (they resolve a DOCTYPE's outside entities) to read XML a client sent.
package controllers

import javax.xml.parsers.{DocumentBuilderFactory, SAXParserFactory}
import javax.xml.stream.XMLInputFactory

import play.api.mvc._

class ImportController(cc: ControllerComponents) extends AbstractController(cc) {

  def importOrders = Action(parse.raw) { request =>
    val factory = DocumentBuilderFactory.newInstance() // expect: own-scala-xxe
    val doc = factory.newDocumentBuilder().parse(request.body.asBytes().get.iterator.asInputStream)
    Ok(doc.getDocumentElement.getTagName)
  }

  def importFeed = Action(parse.raw) { request =>
    val parser = SAXParserFactory.newInstance().newSAXParser() // expect: own-scala-xxe
    parser.parse(request.body.asFile, new FeedHandler)
    Ok("read")
  }

  def importStream = Action(parse.raw) { request =>
    val in = XMLInputFactory.newFactory() // expect: own-scala-xxe
    val reader = in.createXMLStreamReader(request.body.asFile.toURI.toURL.openStream())
    Ok(reader.getLocalName)
  }
}
