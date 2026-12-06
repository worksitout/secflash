-- Sample for own-lua-tls-off (lua-resty-http, cosockets, LuaSec): must be caught on the marked
-- lines. Certificate checks switched off for an outgoing connection.
local http = require("resty.http")
local ssl = require("ssl")

local httpc = http.new()
local res = httpc:request_uri("https://api.partner.example/feed", {
  ssl_verify = false, -- expect: own-lua-tls-off
})

local sock = ngx.socket.tcp()
sock:connect("api.partner.example", 443)
sock:sslhandshake(nil, "api.partner.example", false) -- expect: own-lua-tls-off

local params = { mode = "client", protocol = "tlsv1_2", verify = "none" } -- expect: own-lua-tls-off
local conn = ssl.wrap(sock, params)

return { res = res, conn = conn }
