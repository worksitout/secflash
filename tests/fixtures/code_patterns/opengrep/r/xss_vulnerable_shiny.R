# Sample for sf-r-xss (Shiny, plumber): must be caught on the marked lines. The page address's query
# string or a request value marked as safe HTML or run as script.
library(shiny)

server <- function(input, output, session) {
  output$hello <- renderUI({
    qs <- parseQueryString(session$clientData$url_search)
    HTML(paste0("<h2>Hello ", qs$name, "</h2>")) # expect: sf-r-xss
  })
  observeEvent(input$go, {
    shinyjs::runjs(paste0("alert('", input$message, "')")) # expect: sf-r-xss
  })
}

#* @get /card
#* @serializer html
function(title) {
  as.character(htmltools::HTML(paste0("<div>", title, "</div>"))) # expect: sf-r-xss
}
