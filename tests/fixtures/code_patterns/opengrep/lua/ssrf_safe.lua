-- Sample for sf-lua-ssrf: must not be caught. A host checked against the app's own table first,
-- a fixed address with the value as a number, and the value sent as data.
local http = require("resty.http")

local partners = { ["api.partner.example"] = true, ["cdn.partner.example"] = true }

local host = ngx.var.arg_host
if not partners[host] then
  return ngx.exit(403)
end
local httpc = http.new()
local res = httpc:request_uri("https://" .. host .. "/feed")

local id = tonumber(ngx.var.arg_id)
local product = httpc:request_uri("https://api.shop.example/products/" .. id)

local note = ngx.req.get_body_data()
local sent = httpc:request_uri("https://hooks.shop.example/notes", { method = "POST", body = note })

return { res = res, product = product, sent = sent }
