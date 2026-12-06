// Sample for sf-scala-shell: must not be caught. A fixed program with the value as one
// argument and no shell, a number, and a fixed shell line.
package controllers

import javax.inject._

import play.api.mvc._

import scala.sys.process._

class SafeToolsController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def ping = Action { request =>
    val host = request.getQueryString("host").getOrElse("")
    val out = Seq("ping", "-c", "1", host).!!
    val also = Process(Seq("ping", "-c", "1", host)).!!
    Ok(out + also)
  }

  def wait(seconds: String) = Action {
    val n = seconds.toInt
    Seq("sh", "-c", s"sleep $n").!
    Ok("waited")
  }

  def status = Action {
    Ok(Seq("sh", "-c", "git status | head -5").!!)
  }
}
