-- Sample for sf-lua-redirect that is not caught (2.0.0, seen on the server): a value inside a
-- table with named fields is not followed by Opengrep's Lua reading. Lapis's redirect_to and
-- Kong's Location header are read by our own line rule own-lua-redirect instead.
local lapis = require("lapis")
local app = lapis.Application()

app:get("/back", function(self)
  return { redirect_to = self.params.from }
end)

local Handler = {}

function Handler:access(conf)
  local to = kong.request.get_query_arg("to")
  return kong.response.exit(302, nil, { Location = to })
end

return { app = app, Handler = Handler }
