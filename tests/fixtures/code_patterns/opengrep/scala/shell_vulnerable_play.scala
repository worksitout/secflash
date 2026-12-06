// Sample for sf-scala-shell (Play, scala.sys.process, java.lang.Runtime): must be caught on the
// marked lines. Text handed to a shell, a command line as one text, a program picked by input.
package controllers

import javax.inject._

import play.api.mvc._

import scala.sys.process._

class ToolsController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def ping = Action { request =>
    val host = request.getQueryString("host").getOrElse("")
    val out = Seq("sh", "-c", s"ping -c 1 $host").!! // expect: sf-scala-shell
    Ok(out)
  }

  def lookup(domain: String) = Action {
    val out = ("nslookup " + domain).!! // expect: sf-scala-shell
    Ok(out)
  }

  def tool = Action { request =>
    val program = request.headers.get("X-Tool").getOrElse("true")
    val code = Process(program).! // expect: sf-scala-shell
    Ok(code.toString)
  }

  def legacy = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    Runtime.getRuntime.exec("tar -czf backup.tgz " + name) // expect: sf-scala-shell
    Ok("started")
  }
}
