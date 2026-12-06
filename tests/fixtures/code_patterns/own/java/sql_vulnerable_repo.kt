// Sample for own-java-sql in Kotlin: a value put into SQL text through a string template.
package shop.orders

import org.springframework.jdbc.core.JdbcTemplate

class NoteRepo(private val jdbc: JdbcTemplate) {
    fun byAuthor(author: String): List<String> {
        val sql = "SELECT body FROM notes WHERE author = '$author'"
        return jdbc.queryForList(sql, String::class.java) // expect: own-java-sql
    }

    fun remove(title: String) {
        jdbc.update("DELETE FROM notes WHERE title = '${title.trim()}'") // expect: own-java-sql
    }
}
