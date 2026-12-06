// Sample for sf-scala-deserialize: must not be caught. JSON read into a case class, and a
// serialized file the app wrote itself.
package controllers

import java.io.{FileInputStream, ObjectInputStream}
import javax.inject._

import play.api.libs.json.{Json, OFormat}
import play.api.mvc._

case class Note(title: String, text: String)

object Note {
  implicit val format: OFormat[Note] = Json.format[Note]
}

class SafeImportController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def restore = Action(parse.json) { request =>
    val note = request.body.as[Note]
    Ok(note.title)
  }

  def cache = Action {
    val in = new ObjectInputStream(new FileInputStream("/var/cache/shop/state.bin"))
    Ok(in.readObject().toString)
  }
}
