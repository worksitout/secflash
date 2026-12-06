// Sample for sf-scala-redirect (Play, Akka HTTP, Scalatra): must be caught on the marked lines.
// The address a visitor is sent to comes from the request.
package controllers

import javax.inject._

import akka.http.scaladsl.model.{StatusCodes, Uri}
import akka.http.scaladsl.server.Directives._
import org.scalatra._
import play.api.mvc._

class LoginController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def afterLogin = Action { request =>
    val next = request.getQueryString("next").getOrElse("/")
    Redirect(next) // expect: sf-scala-redirect
  }

  def moved(target: String) = Action {
    MovedPermanently(target) // expect: sf-scala-redirect
  }
}

class BackRoutes {
  val route =
    path("back") {
      headerValueByName("Referer") { from =>
        redirect(Uri(from), StatusCodes.Found) // expect: sf-scala-redirect
      }
    }
}

class Portal extends ScalatraServlet {
  get("/go")(go())

  def go() = redirect(params("to")) // expect: sf-scala-redirect
}

// A controller trait on a ControllerBase built over Scalatra (GitBucket's shape).
trait BackControllerBase extends ControllerBase {
  get("/back")(back())

  def back() = redirect(params("uri")) // expect: sf-scala-redirect
}
