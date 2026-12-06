# Sample for sf-r-ssrf: must not be caught. A fixed host with the value encoded into it, a number, or a
# fixed address.
library(plumber)
library(httr)

#* @get /user
function(name) {
  content(GET(paste0("https://api.example.com/users/", URLencode(name, reserved = TRUE))))
}

#* @get /page
function(page) {
  content(GET(paste0("https://api.example.com/items?page=", as.integer(page))))
}

#* @get /status
function() {
  content(GET("https://status.example.com/"))
}
