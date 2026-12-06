-- Sample for sf-lua-redirect (OpenResty): must be caught on the marked lines. The address a
-- visitor is sent to comes from the request.
local function after_login()
  local next_url = ngx.var.arg_next
  return ngx.redirect(next_url) -- expect: sf-lua-redirect
end

local function back()
  ngx.header["Location"] = ngx.req.get_headers()["referer"] -- expect: sf-lua-redirect
  return ngx.exit(302)
end

return { after_login = after_login, back = back }
