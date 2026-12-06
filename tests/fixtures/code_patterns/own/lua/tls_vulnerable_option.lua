-- A log shipper that passes on the operator's own choice to skip certificate checks: reported
-- as the setting it is (info), not as a check switched off in the code.
local http = require("resty.http")

local function ship(conf, body)
  local opts = { method = "POST", body = body, ssl_verify = true }
  if conf.tls and conf.tls.verify == false then
    opts.ssl_verify = false  -- expect: own-lua-tls-off-option
  end
  if not conf.ssl_verify then
    conf.ssl_verify = "no"  -- expect: own-lua-tls-off-option
  end
  return http.new():request_uri(conf.endpoint, opts)
end

return { ship = ship }
