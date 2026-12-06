// Sample for sf-scala-path (Play, Akka HTTP, java.nio, scala.io): must be caught on the marked
// lines. A file name from the request joined to a folder, or used as the whole path.
package controllers

import java.io.File
import java.nio.file.{Files, Paths}
import javax.inject._

import akka.http.scaladsl.server.Directives._
import play.api.mvc._

import scala.io.Source

class FilesController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  val uploads = "/srv/uploads"

  def download = Action { request =>
    val name = request.getQueryString("file").getOrElse("")
    Ok.sendFile(new File(uploads, name)) // expect: sf-scala-path
  }

  def read(name: String) = Action {
    val text = Source.fromFile(s"$uploads/$name").mkString // expect: sf-scala-path
    Ok(text)
  }

  def remove = Action { request =>
    val target = request.body.asText.getOrElse("")
    Files.delete(Paths.get(uploads, target)) // expect: sf-scala-path
    Ok("gone")
  }

  // An upload kept under the name the visitor gave it.
  def upload = Action(parse.multipartFormData) { request =>
    request.body.file("doc").map {
      case FilePart(key, filename, contentType, file, fileSize, disposition, _) =>
        Files.write(Paths.get(uploads, filename), Files.readAllBytes(file.toPath)) // expect: sf-scala-path
    }
    Ok("kept")
  }
}

class StaticRoutes {
  val route =
    path("files") {
      parameter("name") { name =>
        getFromFile("/srv/public/" + name) // expect: sf-scala-path
      }
    }
}
