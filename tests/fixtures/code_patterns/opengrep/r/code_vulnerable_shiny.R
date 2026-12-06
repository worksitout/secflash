# Sample for sf-r-code (Shiny, plumber): must be caught on the marked lines. Text from the browser
# run as R code, or a function picked by its name.
library(shiny)

server <- function(input, output, session) {
  output$result <- renderPrint({
    eval(parse(text = input$formula)) # expect: sf-r-code
  })
  output$other <- renderPrint({
    do.call(input$fun, list(1:10)) # expect: sf-r-code
  })
}

#* @post /eval
function(req) {
  eval(str2lang(req$postBody)) # expect: sf-r-code
}
