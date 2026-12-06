-- Sample for own-lua-random: must not be caught. resty.random for a token, and math.random for
-- a load balancer's pick.
local random = require("resty.random")
local str = require("resty.string")

local function session_token()
  return str.to_hex(random.bytes(16, true))
end

local function pick(peers)
  return peers[math.random(1, #peers)]
end

return { session_token = session_token, pick = pick }
