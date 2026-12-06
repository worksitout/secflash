-- Sample for own-lua-tls-off: must not be caught. Checks left on, and the words only in a
-- comment and a string.
local http = require("resty.http")

local httpc = http.new()
-- ssl_verify = false was used while testing
local res = httpc:request_uri("https://api.partner.example/feed", { ssl_verify = true })

local sock = ngx.socket.tcp()
sock:sslhandshake(nil, "api.partner.example", true)
local note = "set verify = 'none' only on a test box"

return { res = res, note = note }
