# Sample for sf-r-path (Shiny, plumber): must be caught on the marked lines. A file name from the
# request used as a path.
library(shiny)

server <- function(input, output, session) {
  output$data <- renderTable({
    read.csv(file.path("data", input$dataset)) # expect: sf-r-path
  })
  observeEvent(input$delete, {
    unlink(paste0("uploads/", input$name)) # expect: sf-r-path
  })
}

#* @get /download
function(file, res) {
  plumber::include_file(file.path("files", file), res) # expect: sf-r-path
}

#* @post /save
function(req) {
  saveRDS(req$body$data, file = req$args$name) # expect: sf-r-path
}
