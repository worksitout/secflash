// Sample for sf-scala-xss: must not be caught. Escaped first, sent as JSON or plain text, and a
// Twirl view that escapes what it prints.
package controllers

import javax.inject._

import play.api.libs.json.Json
import play.api.mvc._
import play.twirl.api.HtmlFormat

class SafePagesController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def hello = Action { request =>
    val name = HtmlFormat.escape(request.getQueryString("name").getOrElse("")).body
    Ok(s"<h1>Hello $name</h1>").as(HTML)
  }

  def json = Action { request =>
    Ok(Json.obj("name" -> request.getQueryString("name").getOrElse("")))
  }

  def plain = Action { request =>
    Ok("Hello " + request.getQueryString("name").getOrElse(""))
  }

  def view(text: String) = Action {
    Ok(views.html.note(text))
  }

  def viewAsHtml = Action { request =>
    Ok(views.html.pages.note(request.getQueryString("q").getOrElse(""))).as(HTML)
  }

  def greeting = Action { implicit request =>
    GreetingForm.form.bindFromRequest().fold(errors => BadRequest("no"), greeting => {
      Ok(views.html.greet(greeting.who))
    })
  }

  def notice = Action { implicit request =>
    request.flash.get("notice").map(text => Ok(text)).getOrElse(Ok(""))
  }
}
