# Sample for sf-r-redirect: must not be caught. A fixed page, or a page picked by number.
library(plumber)

#* @get /home
function(req, res) {
  res$status <- 302
  res$setHeader("Location", "/")
}

#* @get /item
function(req, res, id) {
  res$status <- 302
  res$setHeader("Location", paste0("/items/", as.integer(id)))
}
