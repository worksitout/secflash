-- Sample for sf-lua-shell, first half of a two-file case: the request is read here and handed
-- on. The command is built in shell_vulnerable_split_service.lua, where the line must be caught.
local reports = require("lua.shell_vulnerable_split_service")

local title = ngx.var.arg_title
ngx.say(reports.render(title))
