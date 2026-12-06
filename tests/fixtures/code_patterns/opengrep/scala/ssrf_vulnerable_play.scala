// Sample for sf-scala-ssrf (Play WS, sttp, Akka HTTP client, scala.io): must be caught on the
// marked lines. The server fetches an address the visitor chose.
package controllers

import javax.inject._

import akka.actor.ActorSystem
import akka.http.scaladsl.Http
import akka.http.scaladsl.model.HttpRequest
import play.api.libs.ws.WSClient
import play.api.mvc._
import sttp.client3._

import scala.concurrent.ExecutionContext
import scala.io.Source

class FetchController @Inject() (cc: ControllerComponents, ws: WSClient)(implicit
    ec: ExecutionContext,
    system: ActorSystem
) extends AbstractController(cc) {

  def preview = Action.async { request =>
    val target = request.getQueryString("url").getOrElse("")
    ws.url(target).get().map(r => Ok(r.body)) // expect: sf-scala-ssrf
  }

  def hook(callback: String) = Action {
    val backend = HttpClientSyncBackend()
    basicRequest.get(uri"$callback").send(backend) // expect: sf-scala-ssrf
    Ok("sent")
  }

  def mirror = Action.async { request =>
    val from = request.headers.get("X-Mirror").getOrElse("")
    Http().singleRequest(HttpRequest(uri = from)).map(_ => Ok("mirrored")) // expect: sf-scala-ssrf
  }

  def raw = Action { request =>
    val page = request.getQueryString("page").getOrElse("")
    Ok(Source.fromURL("http://" + page).mkString) // expect: sf-scala-ssrf
  }
}
