// Sample for own-scala-sql: Ebean raw SQL and a JPA native query with a value pasted in.
package repos

import io.ebean.{DB, RawSqlBuilder}
import javax.persistence.EntityManager

class OrderRepo(em: EntityManager) {
  def byCustomer(customer: String) = {
    val text = "SELECT id, total FROM orders WHERE customer = '" + customer + "'"
    val raw = RawSqlBuilder.parse(text).create  // expect: own-scala-sql
    DB.find(classOf[Order]).setRawSql(raw).findList
  }

  def total(customer: String) =
    DB.sqlQuery("x").findOne  // a fixed text: not caught
  def native(region: String) =
    em.createNativeQuery(s"SELECT * FROM orders WHERE region = '$region'").getResultList  // expect: own-scala-sql
}

// Two handlers share a parameter name: the String one is text, whatever the Long one is.
class CustomerRepo {
  def byId(customerId: Long) = DB.find(classOf[Customer], customerId)

  def rawById(customerId: String) = {
    val text = "SELECT * FROM customer WHERE id = " + customerId
    RawSqlBuilder.parse(text).create  // expect: own-scala-sql
  }
}
