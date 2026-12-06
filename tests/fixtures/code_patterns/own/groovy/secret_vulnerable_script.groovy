// Sample for own-groovy-secret in a Groovy script: must be caught on the marked line.
import groovy.sql.Sql

def dbPassword = "Wint3r-Sh0p-2026" // expect: own-groovy-secret
def sql = Sql.newInstance("jdbc:postgresql://db/shop", "shop", dbPassword, "org.postgresql.Driver")
println sql.firstRow("SELECT count(*) FROM orders")
