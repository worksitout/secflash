// Sample for own-scala-sql: must not be caught. The interpolators that bind, placeholders, a
// table name and a number pasted in, and text that is not sent to a database.
package repos

import java.sql.Connection

import anorm._
import slick.jdbc.PostgresProfile.api._

class NotesRepo(conn: Connection) {
  val table = "notes"

  def search(term: String)(implicit c: Connection) = {
    SQL"SELECT * FROM notes WHERE title LIKE $term".as(SqlParser.str("title").*)
    SQL("SELECT * FROM notes WHERE title = {t}").on("t" -> term).as(SqlParser.str("title").*)
    sql"SELECT * FROM notes WHERE title = $term".as[String]
  }

  def page(page: Int, size: Int)(implicit c: Connection) =
    SQL(s"SELECT * FROM $table LIMIT $size OFFSET ${page * size}").as(SqlParser.str("title").*)

  def find(term: String) = {
    val ps = conn.prepareStatement("SELECT * FROM notes WHERE title = ?")
    ps.setString(1, term)
    ps.executeQuery()
  }

  def describe(term: String) = s"SELECT * FROM notes WHERE title = $term"
}
