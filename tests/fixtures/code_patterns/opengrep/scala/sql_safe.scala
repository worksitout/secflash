// Sample for sf-scala-sql: must not be caught. The interpolators that bind (Anorm's SQL"...",
// Slick's sql"... $x", Doobie's fr"..."), .on(...), a placeholder, and a number.
package controllers

import javax.inject._

import anorm._
import doobie.implicits._
import play.api.db.Database
import play.api.mvc._
import slick.jdbc.PostgresProfile.api._

class SafeController @Inject() (cc: ControllerComponents, db: Database)
    extends AbstractController(cc) {

  def search = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    val rows = db.withConnection { implicit c =>
      SQL"SELECT * FROM products WHERE name = $name".as(SqlParser.str("name").*)
      SQL("SELECT * FROM products WHERE name = {name}").on("name" -> name).as(SqlParser.str("name").*)
    }
    val slick = sql"SELECT * FROM products WHERE name = $name".as[String]
    val doobie = fr"SELECT * FROM products WHERE name = $name"
    db.withConnection { conn =>
      val ps = conn.prepareStatement("SELECT * FROM products WHERE name = ?")
      ps.setString(1, name)
      ps.executeQuery()
    }
    Ok(rows.mkString(",") + slick.toString + doobie.toString)
  }

  def page(n: String) = Action {
    val number = n.toInt
    db.withConnection { implicit c =>
      SQL(s"SELECT * FROM products LIMIT 20 OFFSET ${number * 20}").as(SqlParser.str("name").*)
    }
    Ok("page")
  }
}
