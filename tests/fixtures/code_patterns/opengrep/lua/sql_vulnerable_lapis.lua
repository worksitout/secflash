-- Sample for sf-lua-sql (Lapis, a Kong plugin): must be caught on the marked lines. An action's
-- params and a plugin's query argument pasted into SQL text.
local lapis = require("lapis")
local db = require("lapis.db")

local app = lapis.Application()

app:get("/search", function(self)
  local rows = db.query("SELECT * FROM posts WHERE title LIKE '%" .. self.params.q .. "%'") -- expect: sf-lua-sql
  return { json = rows }
end)

local Handler = { PRIORITY = 1000, VERSION = "1.0.0" }

function Handler:access(conf)
  local team = kong.request.get_query_arg("team")
  local pg = conf.pg
  pg:query("SELECT * FROM members WHERE team = '" .. team .. "'") -- expect: sf-lua-sql
end

return { app = app, Handler = Handler }
