// Sample for sf-scala-sql, first half of a two-file case: the request is read here and handed
// on. The SQL is built in sql_vulnerable_split_service.scala, where the line must be caught.
package controllers

import javax.inject._

import play.api.mvc._
import services.UserDirectory

class UsersController @Inject() (cc: ControllerComponents, users: UserDirectory)
    extends AbstractController(cc) {

  def find = Action { request =>
    val who = request.getQueryString("who").getOrElse("")
    Ok(users.lookup(who).mkString(","))
  }
}
