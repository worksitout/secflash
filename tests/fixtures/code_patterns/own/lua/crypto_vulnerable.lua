-- Sample for own-lua-pwhash (lua-nginx-module): must be caught on the marked line. A password
-- kept as its MD5 hash.
local function check_login(user, password)
  local hashed = ngx.md5(password) -- expect: own-lua-pwhash
  return hashed == user.hash
end

return check_login
