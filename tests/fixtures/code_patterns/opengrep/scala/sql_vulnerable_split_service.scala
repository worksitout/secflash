// Sample for sf-scala-sql, second half of a two-file case: nothing here reads what was sent.
// The name comes from sql_vulnerable_split_controller.scala; the marked line must be caught.
package services

import javax.inject._

import anorm._
import play.api.db.Database

class UserDirectory @Inject() (db: Database) {
  def lookup(who: String): List[String] = db.withConnection { implicit c =>
    SQL(s"SELECT name FROM users WHERE name LIKE '%$who%'").as(SqlParser.str("name").*) // expect: sf-scala-sql
  }
}
