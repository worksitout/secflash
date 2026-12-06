-- Sample for sf-lua-redirect: must not be caught. A path on this site checked first, and fixed
-- addresses.
local function after_login()
  local next_url = ngx.var.arg_next
  if not next_url:match("^/[^/]") then
    return ngx.redirect("/")
  end
  return ngx.redirect(next_url)
end

local function home()
  local id = tonumber(ngx.var.arg_id)
  return ngx.redirect("/home?id=" .. id)
end

return { after_login = after_login, home = home }
