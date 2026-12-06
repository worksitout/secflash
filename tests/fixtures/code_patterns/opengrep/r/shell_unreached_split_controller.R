# Sample for sf-r-shell across files (plumber): the request is read here and handed to a helper in
# shell_unreached_split_service.R, which runs it in a shell.
library(plumber)

#* @get /report
function(title) {
  make_report(title)
}
