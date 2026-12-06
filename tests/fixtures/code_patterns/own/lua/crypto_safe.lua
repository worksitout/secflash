-- Sample for own-lua-pwhash: must not be caught. MD5 of a page's text for a cache key.
local function cache_key(body)
  return "page:" .. ngx.md5(body)
end

return cache_key
