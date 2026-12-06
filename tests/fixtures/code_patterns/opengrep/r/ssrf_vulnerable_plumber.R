# Sample for sf-r-ssrf (plumber, Shiny): must be caught on the marked lines. The address of an
# outgoing request taken from the request.
library(plumber)
library(httr)

#* @get /fetch
function(url) {
  content(GET(url)) # expect: sf-r-ssrf
}

#* @post /hook
function(req) {
  httr2::request(req$body$callback) # expect: sf-r-ssrf
}

server <- function(input, output, session) {
  output$page <- renderText({
    download.file(input$source, destfile = tempfile()) # expect: sf-r-ssrf
  })
}
