-- Sample for sf-lua-path: must not be caught. A name refused when it holds "..", a name kept to
-- its own characters, a number, and a fixed path.
local uploads = "/srv/uploads/"

local name = ngx.var.arg_file
if name:find("..", 1, true) then
  return ngx.exit(400)
end
local f = io.open(uploads .. name, "rb")

local other = ngx.var.arg_other
if not other:match("^[%w_-]+$") then
  return ngx.exit(400)
end
local g = io.open(uploads .. other, "rb")

local page = tonumber(ngx.var.arg_page)
local h = io.open(uploads .. "page" .. page .. ".txt", "rb")
local terms = io.open("/srv/terms.txt", "rb")

return { f = f, g = g, h = h, terms = terms }
