-- Sample for sf-lua-xss: must not be caught. Escaped first, a JSON response, and a page with only
-- the app's own text.
local cjson = require("cjson")
local escape = require("lapis.html").escape

ngx.header.content_type = "text/html"
local args = ngx.req.get_uri_args()
ngx.say("<h1>Hello ", escape(args.name), "</h1>")
ngx.say("<p>Welcome</p>")

local function api()
  ngx.header.content_type = "application/json"
  ngx.say(cjson.encode({ name = ngx.var.arg_name }))
end

return api
