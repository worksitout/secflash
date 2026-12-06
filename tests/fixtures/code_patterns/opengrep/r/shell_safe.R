# Sample for sf-r-shell: must not be caught. Quoted for the shell, a number, a program started with
# no shell and the value as one argument, or a fixed command.
library(shiny)

server <- function(input, output, session) {
  observeEvent(input$go, {
    system(paste("ping -c 1", shQuote(input$host)))
    system(paste("sleep", as.integer(input$seconds)))
    processx::run("ping", c("-c", "1", input$host))
    system("uptime")
  })
}

backup <- function(dir) {
  system(paste("tar -czf backup.tgz", dir))
}
