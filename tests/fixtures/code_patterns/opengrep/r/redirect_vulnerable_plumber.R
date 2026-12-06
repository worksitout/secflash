# Sample for sf-r-redirect (plumber): must be caught on the marked lines. The Location of a
# redirect taken from the request.
library(plumber)

#* @get /login
function(req, res, next_page) {
  res$status <- 302
  res$setHeader("Location", next_page) # expect: sf-r-redirect
}

#* @get /out
function(req, res) {
  res$status <- 302
  res$setHeader("Location", req$argsQuery$to) # expect: sf-r-redirect
}
