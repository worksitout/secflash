-- Sample for sf-lua-shell, second half of a two-file case: nothing here reads what was sent. The
-- title comes from shell_vulnerable_split_controller.lua, and the marked line must be caught.
local _M = {}

function _M.render(title)
  local pipe = io.popen("make-report --title '" .. title .. "'") -- expect: sf-lua-shell
  local out = pipe:read("*a")
  pipe:close()
  return out
end

return _M
