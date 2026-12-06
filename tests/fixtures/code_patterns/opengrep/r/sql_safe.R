# Sample for sf-r-sql: must not be caught. Values handed over as parameters, quoted by DBI,
# interpolated by sqlInterpolate or glue_sql, a number, or a fixed query.
library(shiny)
library(DBI)

server <- function(input, output, session) {
  output$a <- renderTable({
    dbGetQuery(con, "SELECT * FROM sales WHERE region = ?", params = list(input$region))
  })
  output$b <- renderTable({
    dbGetQuery(con, paste0("SELECT * FROM sales WHERE region = ", dbQuoteString(con, input$region)))
  })
  output$c <- renderTable({
    sql <- sqlInterpolate(con, "SELECT * FROM t WHERE name = ?name", name = input$name)
    dbGetQuery(con, sql)
  })
  output$d <- renderTable({
    dbGetQuery(con, paste("SELECT * FROM t LIMIT", as.integer(input$n)))
  })
  output$e <- renderTable({
    dbGetQuery(con, glue::glue_sql("SELECT * FROM t WHERE id = {input$id}", .con = con))
  })
}

count_rows <- function(con, table_name) {
  dbGetQuery(con, paste("SELECT count(*) FROM", table_name))
}
