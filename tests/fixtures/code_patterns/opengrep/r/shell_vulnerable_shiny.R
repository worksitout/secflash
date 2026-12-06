# Sample for sf-r-shell (Shiny, plumber): must be caught on the marked lines. A command line built
# from what the browser sends.
library(shiny)

server <- function(input, output, session) {
  observeEvent(input$go, {
    system(paste("ping -c 1", input$host)) # expect: sf-r-shell
    system2("tar", args = c("-czf", input$archive, "data/")) # expect: sf-r-shell
    out <- processx::run(input$tool, c("--version")) # expect: sf-r-shell
  })
}

#* @post /convert
function(req) {
  system(sprintf("convert %s out.png", req$body$file), intern = TRUE) # expect: sf-r-shell
}
