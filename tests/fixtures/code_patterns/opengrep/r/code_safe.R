# Sample for sf-r-code: must not be caught. A function chosen from a fixed list, a number, or fixed
# code.
library(shiny)

server <- function(input, output, session) {
  output$result <- renderPrint({
    fun <- switch(input$fun, mean = mean, median = median)
    fun(1:10)
  })
  output$power <- renderPrint({
    eval(parse(text = paste0("2^", as.integer(input$n))))
  })
  output$fixed <- renderPrint({
    eval(parse(text = "1 + 1"))
  })
}
