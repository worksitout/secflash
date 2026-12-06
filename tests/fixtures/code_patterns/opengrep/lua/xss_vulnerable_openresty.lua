-- Sample for sf-lua-xss (OpenResty): must be caught on the marked lines. Request data printed
-- into a response set to HTML.
ngx.header.content_type = "text/html; charset=utf-8"

local args = ngx.req.get_uri_args()
ngx.say("<h1>Hello ", args.name, "</h1>") -- expect: sf-lua-xss

local path = ngx.var.uri
ngx.print("<p>No page at " .. path .. "</p>") -- expect: sf-lua-xss
