// Sample for own-scala-cookie: must be caught on the marked lines. A sign-in cookie made with
// HttpOnly or Secure written off.
package controllers

import akka.http.scaladsl.model.headers.HttpCookie
import play.api.mvc._

class LoginController(cc: ControllerComponents) extends AbstractController(cc) {

  def login = Action { request =>
    val token = Tokens.issue()
    Redirect("/").withCookies(Cookie("session", token, httpOnly = false)) // expect: own-scala-cookie
  }

  val remember = HttpCookie("remember_me", value = "1", secure = false) // expect: own-scala-cookie
}
