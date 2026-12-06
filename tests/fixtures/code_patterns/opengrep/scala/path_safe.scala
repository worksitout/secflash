// Sample for sf-scala-path: must not be caught. Only the last part of the name kept, the full
// path checked to stay inside the folder before it is used, a number, and a fixed path.
package controllers

import java.io.{File, FileInputStream}
import java.nio.file.{Files, Paths}
import javax.inject._

import org.apache.commons.io.FilenameUtils
import play.api.mvc._

import scala.io.Source

class SafeFilesController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  val uploads = Paths.get("/srv/uploads")

  def download = Action { request =>
    val name = FilenameUtils.getName(request.getQueryString("file").getOrElse(""))
    Ok.sendFile(new File(uploads.toFile, name))
  }

  def open = Action { request =>
    val full = uploads.resolve(request.getQueryString("file").getOrElse("")).normalize()
    if (!full.startsWith(uploads)) Forbidden("no") else Ok(Files.readAllBytes(full))
  }

  def page(n: String) = Action {
    val number = n.toInt
    Ok(Source.fromFile(s"/srv/pages/page$number.txt").mkString + Source.fromFile("/srv/terms.txt").mkString)
  }

  // The server's own temporary file of an upload: Play names it, the visitor does not.
  def upload = Action(parse.multipartFormData) { request =>
    val sizes = request.body.file("doc").map {
      case FilePart(key, filename, contentType, file, fileSize, disposition, _) =>
        logger.info(s"got $filename")
        cleanUp(file)
    }
    val other = request.body.file("pic").map(part => new FileInputStream(part.ref.path.toFile))
    Ok(s"$sizes $other")
  }

  private def cleanUp(tmp: File) = {
    Files.deleteIfExists(tmp.toPath)
  }
}
