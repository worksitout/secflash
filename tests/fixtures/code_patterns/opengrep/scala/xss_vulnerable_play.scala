// Sample for sf-scala-xss (Play, Twirl's Html, Akka HTTP): must be caught on the marked lines.
// Request data put into a page as markup.
package controllers

import javax.inject._

import akka.http.scaladsl.model.{ContentTypes, HttpEntity}
import akka.http.scaladsl.server.Directives._
import play.api.mvc._
import play.twirl.api.Html

class PagesController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def hello = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    Ok(s"<h1>Hello $name</h1>").as(HTML) // expect: sf-scala-xss
  }

  def note(text: String) = Action {
    Ok(views.html.note(Html(text))) // expect: sf-scala-xss
  }

  def missing = Action { request =>
    NotFound("<p>No page at " + request.path + "</p>").as("text/html") // expect: sf-scala-xss
  }

  def greeting = Action { implicit request =>
    val filled = GreetingForm.form.bindFromRequest()
    filled.fold(errors => BadRequest("no"), greeting => {
      val who = greeting.who
      Ok(Html(who)) // expect: sf-scala-xss
    })
  }

  def notice = Action { implicit request =>
    val page = request.flash.get("notice").map { text =>
      Ok(Html(s"<p>$text</p>")) // expect: sf-scala-xss
    }.getOrElse(Ok(""))
    page
  }

  def agent = Action { implicit request =>
    val page = request.headers.get("User-Agent").map { ua => Ok(ua) }.getOrElse(Ok(""))
    page.as(HTML) // expect: sf-scala-xss
  }

  def banner = Action { implicit request =>
    Ok(new Html("<b>" + request.getQueryString("b").getOrElse("") + "</b>")) // expect: sf-scala-xss
  }
}

class HelloRoutes {
  val route =
    path("hello") {
      parameter("who") { who =>
        complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, s"<p>Hi $who</p>")) // expect: sf-scala-xss
      }
    }
}
