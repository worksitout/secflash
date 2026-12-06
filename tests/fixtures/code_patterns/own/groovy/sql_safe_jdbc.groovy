// Sample for own-groovy-sql with JDBC and JdbcTemplate: must not be caught. Placeholders with the
// value handed over apart.
import java.sql.DriverManager
import org.springframework.jdbc.core.JdbcTemplate

def customer = System.getenv("CUSTOMER")
def conn = DriverManager.getConnection("jdbc:h2:mem:shop")
def ps = conn.prepareStatement("SELECT * FROM orders WHERE customer = ?")
ps.setString(1, customer)
def rows = ps.executeQuery()

def jdbc = new JdbcTemplate(dataSource)
jdbc.queryForList("SELECT * FROM invoices WHERE customer = ?", customer)
