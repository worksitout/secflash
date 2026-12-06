// Sample for own-scala-sql (Anorm, Slick, Doobie, JDBC): must be caught on the marked lines.
// A value pasted into SQL text, with no request in sight.
package repos

import java.sql.Connection

import anorm._
import doobie._
import slick.jdbc.PostgresProfile.api._

class NotesRepo(conn: Connection) {
  def search(term: String)(implicit c: Connection) =
    SQL(s"SELECT * FROM notes WHERE title LIKE '%$term%'").as(SqlParser.str("title").*) // expect: own-scala-sql

  def rename(folder: String, name: String) =
    conn.createStatement().executeUpdate("UPDATE notes SET folder = '" + name + "' WHERE folder = '" + folder + "'") // expect: own-scala-sql

  def bySlug(slug: String) = sql"SELECT * FROM notes WHERE slug = '#$slug'".as[String] // expect: own-scala-sql

  def ordered(column: String, direction: String) =
    fr"SELECT * FROM notes ORDER BY title " ++ Fragment.const(direction) // expect: own-scala-sql
}
