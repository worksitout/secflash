# Sample for sf-r-sql (Shiny, DBI, sqldf): must be caught on the marked lines. SQL text built from
# an input's value.
library(shiny)
library(DBI)

server <- function(input, output, session) {
  output$table <- renderTable({
    q <- paste0("SELECT * FROM sales WHERE region = '", input$region, "'")
    dbGetQuery(con, q) # expect: sf-r-sql
  })
  output$other <- renderTable({
    sqldf(paste("SELECT * FROM df WHERE name =", input[["name"]])) # expect: sf-r-sql
  })
}
