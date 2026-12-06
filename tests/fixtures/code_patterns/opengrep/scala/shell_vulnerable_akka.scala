// Sample for sf-scala-shell and sf-scala-path (Akka HTTP and Pekko HTTP): must be caught on the
// marked lines. Values a route hands its block when directives are joined with & or |, hand over
// several values at once, match a part of the path or come as a map.
package routes

import akka.http.scaladsl.server.Directives._
import scala.sys.process._

class ToolRoutes {
  def run(cmd: String): String = s"/bin/bash -c $cmd".!! // expect: sf-scala-shell

  val route =
    (get & parameter("verbose".as[Int]) & parameter("cmd")) { (v, cmd) =>
      complete(run(cmd))
    } ~
      (parameter("command") | parameter("cmd")) { cmd =>
        complete(s"/bin/bash -c $cmd".!!) // expect: sf-scala-shell
      } ~
      path("logs" / Segment) { name =>
        getFromFile(s"/var/log/app/$name") // expect: sf-scala-path
      } ~
      parameterMap { params =>
        getFromBrowseableDirectory(params("dir")) // expect: sf-scala-path
      } ~
      parameters("a", "b") { (a, b) =>
        complete(s"/bin/bash -c $b".!!) // expect: sf-scala-shell
      }
}
