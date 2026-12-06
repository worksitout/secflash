# Sample for sf-r-path: must not be caught. Only the last part of the name is kept, the file Shiny
# kept an upload in, a number, or a fixed path.
library(shiny)

server <- function(input, output, session) {
  output$data <- renderTable({
    read.csv(file.path("data", basename(input$dataset)))
  })
  output$upload <- renderTable({
    read.csv(input$file$datapath)
  })
  output$report <- renderText({
    readLines(paste0("reports/", as.integer(input$id), ".txt"))
  })
  output$about <- renderText({
    readLines("about.txt")
  })
  output$download <- downloadHandler(
    filename = "data.csv",
    content = function(file) {
      write.csv(mtcars, file)
    }
  )
}

#* @get /dataset
function(file) {
  readLines(file.path("datasets", gsub("\\W", "", file)))
}
