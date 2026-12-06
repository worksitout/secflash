-- Sample for sf-lua-ssrf (OpenResty with lua-resty-http, cosockets, an APISIX plugin): must be
-- caught on the marked lines. The server fetches or connects to an address the visitor chose.
local http = require("resty.http")

local args = ngx.req.get_uri_args()
local httpc = http.new()
local res = httpc:request_uri(args.url, { method = "GET" }) -- expect: sf-lua-ssrf

local sock = ngx.socket.tcp()
local ok = sock:connect(ngx.var.http_x_backend, 80) -- expect: sf-lua-ssrf

local _M = {}

function _M.access(conf, ctx)
  local core = require("apisix.core")
  local hook = core.request.header(ctx, "X-Hook")
  local client = http.new()
  return client:request_uri("https://" .. hook .. "/notify") -- expect: sf-lua-ssrf
end

return { res = res, ok = ok, plugin = _M }
