-- Sample for own-lua-redirect: must not be caught. A fixed address, the app's own URL helper,
-- and a value checked to be a path on this site first.
local lapis = require("lapis")
local app = lapis.Application()

app:get("/done", function(self)
  return { redirect_to = "/home" }
end)

app:get("/profile", function(self)
  return { redirect_to = self:url_for("profile") }
end)

local Handler = {}

function Handler:access(conf)
  local to = kong.request.get_query_arg("to")
  if not to:match("^/[^/]") then
    to = "/"
  end
  return kong.response.exit(302, nil, { Location = to })
end

return { app = app, Handler = Handler }
