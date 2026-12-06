-- Sample for own-lua-random (OpenResty): must be caught on the marked line. math.random makes a
-- session token.
local chars = "abcdefghijklmnopqrstuvwxyz0123456789"

local function session_token()
  local out = {}
  for i = 1, 32 do
    local n = math.random(1, #chars) -- expect: own-lua-random
    out[i] = chars:sub(n, n)
  end
  return table.concat(out)
end

return session_token
