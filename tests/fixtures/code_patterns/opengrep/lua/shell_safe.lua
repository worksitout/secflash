-- Sample for sf-lua-shell: must not be caught. A table of arguments with no shell, a number,
-- and a fixed command line.
local shell = require("resty.shell")

local host = ngx.var.arg_host
local ok = shell.run({ "ping", "-c", "1", host })
local proc = ngx.pipe.spawn({ "nslookup", host })

local seconds = tonumber(ngx.var.arg_s)
os.execute("sleep " .. seconds)

os.execute("logrotate /etc/logrotate.conf")

return { ok = ok, proc = proc }
