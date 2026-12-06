// Sample for own-groovy-sql with JDBC and JdbcTemplate (Java APIs: a GString is turned into a
// String with its values pasted in): must be caught on the marked lines.
import java.sql.DriverManager
import org.springframework.jdbc.core.JdbcTemplate

def customer = System.getenv("CUSTOMER")
def conn = DriverManager.getConnection("jdbc:h2:mem:shop")
def stmt = conn.createStatement()
def rows = stmt.executeQuery("SELECT * FROM orders WHERE customer = '$customer'") // expect: own-groovy-sql

def jdbc = new JdbcTemplate(dataSource)
def query = "SELECT * FROM invoices WHERE customer = '$customer'"
jdbc.queryForList(query) // expect: own-groovy-sql
