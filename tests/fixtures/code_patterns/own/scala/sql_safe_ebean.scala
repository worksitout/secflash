// Sample for own-scala-sql: must not be caught. Ebean raw SQL and a JPA native query with
// fixed text and bound parameters.
package repos

import io.ebean.{DB, RawSqlBuilder}
import javax.persistence.EntityManager

class OrderRepo(em: EntityManager) {
  def byCustomer(customer: String) = {
    val raw = RawSqlBuilder.parse("SELECT id, total FROM orders WHERE customer = :c").create
    DB.find(classOf[Order]).setRawSql(raw).setParameter("c", customer).findList
  }

  def native(region: String) =
    em.createNativeQuery("SELECT * FROM orders WHERE region = ?1").setParameter(1, region).getResultList
}

// A Long parameter pasted in is a number.
class CustomerRepo {
  def rawById(customerId: Long) = {
    val text = "SELECT * FROM customer WHERE id = " + customerId
    RawSqlBuilder.parse(text).create
  }
}
