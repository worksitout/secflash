// Sample for sf-scala-deserialize (Play, Java serialization, XStream): must be caught on the
// marked lines. The request body is rebuilt into whatever class it names.
package controllers

import java.io.{ByteArrayInputStream, ObjectInputStream}
import javax.inject._

import com.thoughtworks.xstream.XStream
import play.api.mvc._

class ImportController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def restore = Action(parse.raw) { request =>
    val bytes = request.body.asBytes().map(_.toArray).getOrElse(Array.emptyByteArray)
    val in = new ObjectInputStream(new ByteArrayInputStream(bytes)) // expect: sf-scala-deserialize
    Ok(in.readObject().toString)
  }

  def load = Action { request =>
    val xml = request.body.asText.getOrElse("")
    val xstream = new XStream()
    Ok(xstream.fromXML(xml).toString) // expect: sf-scala-deserialize
  }
}
