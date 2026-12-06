-- Sample for own-lua-redirect (Lapis, a Kong plugin): must be caught on the marked lines. The
-- address a visitor is sent to comes from the request, written as a table field.
local lapis = require("lapis")
local app = lapis.Application()

app:get("/back", function(self)
  return { redirect_to = self.params.from } -- expect: own-lua-redirect
end)

local Handler = {}

function Handler:access(conf)
  local to = kong.request.get_query_arg("to")
  return kong.response.exit(302, nil, { Location = to }) -- expect: own-lua-redirect
end

return { app = app, Handler = Handler }
