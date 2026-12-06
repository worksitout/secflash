// Sample for sf-scala-sql that is not caught (2.0.0, seen on the server): a Scalatra route
// written as a block straight in the class body. Opengrep follows data inside methods and
// lambdas; the same code moved into a method is caught (sql_vulnerable_akka.scala).
package routes

import java.sql.Connection

import org.scalatra._

class Lookup(conn: Connection) extends ScalatraServlet {
  get("/find") {
    val who = params("who")
    conn.createStatement().executeQuery(s"SELECT * FROM users WHERE name = '$who'")
  }
}
