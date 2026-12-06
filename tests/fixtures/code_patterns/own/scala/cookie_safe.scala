// Sample for own-scala-cookie: must not be caught. The sign-in cookie keeps its flags; a theme
// cookie the page's script reads may leave HttpOnly off.
package controllers

import play.api.mvc._

class SafeLoginController(cc: ControllerComponents) extends AbstractController(cc) {

  def login = Action { request =>
    val token = Tokens.issue()
    Redirect("/").withCookies(
      Cookie("session", token, httpOnly = true, secure = true),
      Cookie("theme", "dark", httpOnly = false)
    )
  }
}
