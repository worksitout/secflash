// Sample for sf-scala-redirect: must not be caught. A path on this site checked first, an
// address from the app's own list, a reverse route and fixed addresses.
package controllers

import javax.inject._

import play.api.mvc._

class SafeLoginController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  val places = Set("/home", "/account")

  def afterLogin = Action { request =>
    val next = request.getQueryString("next").getOrElse("/")
    if (next.startsWith("/") && !next.startsWith("//")) Redirect(next) else Redirect("/")
  }

  def menu = Action { request =>
    val to = request.getQueryString("to").getOrElse("/home")
    if (places.contains(to)) SeeOther(to) else SeeOther("/home")
  }

  def home(id: String) = Action {
    val n = id.toInt
    Redirect(routes.HomeController.index()).flashing("id" -> n.toString)
  }

  // A helper of the app's own named redirect: the e-mail goes into a cookie, the address is fixed.
  def reset = Action { implicit request =>
    ResetForm.form.bindFromRequest().fold(
      errors => BadRequest("no"),
      data => {
        def redirect(email: String) = Redirect(routes.Auth.resetSent()).withCookies(Cookie("reset", email))
        redirect(data.email)
      }
    )
  }

  // A reverse route with the visitor's value as its parameter: the address is the app's own.
  def sent = Action { request =>
    Redirect(routes.Auth.resetSent(request.getQueryString("email").getOrElse("")))
  }
}
