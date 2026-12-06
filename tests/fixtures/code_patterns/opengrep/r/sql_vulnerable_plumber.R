# Sample for sf-r-sql (plumber, DBI): must be caught on the marked lines. SQL text built from what
# the request sends.
library(plumber)
library(DBI)

#* @get /users
function(name) {
  sql <- paste0("SELECT id FROM users WHERE name = '", name, "'")
  dbGetQuery(con, sql) # expect: sf-r-sql
}

#* @post /notes
function(req) {
  DBI::dbExecute(con, sprintf("DELETE FROM notes WHERE id = %s", req$argsBody$id)) # expect: sf-r-sql
}

pr() |>
  pr_get("/orders", function(status) {
    pool::dbGetQuery(pool, paste("SELECT * FROM orders WHERE status =", status)) # expect: sf-r-sql
  })
