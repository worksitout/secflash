# Sample for sf-r-xss: must not be caught. Escaped first, built with tags (which escape), a number,
# or fixed HTML.
library(shiny)

server <- function(input, output, session) {
  output$hello <- renderUI({
    qs <- parseQueryString(session$clientData$url_search)
    HTML(paste0("<h2>Hello ", htmltools::htmlEscape(qs$name), "</h2>"))
  })
  output$tagged <- renderUI({
    tags$h2("Hello ", input$name)
  })
  output$count <- renderUI({
    HTML(paste0("<b>", as.integer(input$n), "</b>"))
  })
  output$fixed <- renderUI({
    HTML("<hr>")
  })
}
