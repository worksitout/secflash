// Sample for sf-scala-sql (Play, Anorm, Slick, Doobie, JDBC): must be caught on the marked
// lines. Request data pasted into SQL text: s"...", +, Slick's #$ and a route's parameter.
package controllers

import javax.inject._

import anorm._
import doobie._
import doobie.implicits._
import play.api.db.Database
import play.api.mvc._
import slick.jdbc.PostgresProfile.api._

class ProductsController @Inject() (cc: ControllerComponents, db: Database)
    extends AbstractController(cc) {

  def search = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    val rows = db.withConnection { implicit c =>
      SQL(s"SELECT * FROM products WHERE name = '$name'").as(SqlParser.str("name").*) // expect: sf-scala-sql
    }
    Ok(rows.mkString(","))
  }

  def byTag = Action { implicit request =>
    val tag = request.queryString.get("tag").flatMap(_.headOption).getOrElse("")
    db.withConnection { conn =>
      val st = conn.createStatement()
      st.executeQuery("SELECT * FROM products WHERE tag = '" + tag + "'") // expect: sf-scala-sql
    }
    Ok("done")
  }

  def show(slug: String) = Action {
    val q = sql"SELECT * FROM pages WHERE slug = '#$slug'".as[String] // expect: sf-scala-sql
    Ok(q.toString)
  }

  def sorted(order: Option[String]) = Action.async {
    val frag = fr"SELECT * FROM products ORDER BY " ++ Fragment.const(order.getOrElse("id")) // expect: sf-scala-sql
    scala.concurrent.Future.successful(Ok(frag.toString))
  }

  def rename = Action(parse.formUrlEncoded) { request =>
    val title = request.body.get("title").flatMap(_.headOption).getOrElse("")
    db.withConnection { implicit c =>
      SQL(s"UPDATE pages SET title = '${title}' WHERE id = 1").executeUpdate() // expect: sf-scala-sql
    }
    Ok("saved")
  }
}
