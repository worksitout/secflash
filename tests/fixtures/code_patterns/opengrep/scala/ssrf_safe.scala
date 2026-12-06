// Sample for sf-scala-ssrf: must not be caught. A fixed host with the value only as a number,
// a host checked against the app's own list first, and the value sent as data.
package controllers

import javax.inject._

import play.api.libs.ws.WSClient
import play.api.mvc._

import scala.concurrent.{ExecutionContext, Future}

class SafeFetchController @Inject() (cc: ControllerComponents, ws: WSClient)(implicit
    ec: ExecutionContext
) extends AbstractController(cc) {
  val partners = Set("api.partner.example", "cdn.partner.example")

  def product = Action.async { request =>
    val id = request.getQueryString("id").getOrElse("0").toInt
    ws.url(s"https://api.shop.example/products/$id").get().map(r => Ok(r.body))
  }

  def partner = Action.async { request =>
    val host = request.getQueryString("host").getOrElse("")
    if (partners.contains(host)) ws.url(s"https://$host/feed").get().map(r => Ok(r.body))
    else Future.successful(Forbidden("no"))
  }

  def report = Action.async { request =>
    val note = request.body.asText.getOrElse("")
    ws.url("https://hooks.shop.example/notes").post(note).map(_ => Ok("sent"))
  }

  private val quoteUrl = "https://quotes.shop.example/v1/%s/latest"

  def quote(symbol: String) = Action.async {
    ws.url(quoteUrl.format(symbol)).get().map(r => Ok(r.body))
  }
}
