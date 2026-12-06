// Sample for sf-scala-shell (Akka HTTP): must not be caught. A number matched from the path
// handed to a fixed program as one argument, a value handed the same way, and a route block with
// no outside value.
package routes

import akka.http.scaladsl.server.Directives._
import scala.sys.process._

class SafeToolRoutes {
  val route =
    path("wait" / IntNumber) { seconds =>
      complete(Seq("sleep", seconds.toString).!!)
    } ~
      parameter("host") { host =>
        complete(Seq("ping", "-c", "1", host).!!)
      } ~
      pathPrefix("status") {
        complete("git status".!!)
      }
}
