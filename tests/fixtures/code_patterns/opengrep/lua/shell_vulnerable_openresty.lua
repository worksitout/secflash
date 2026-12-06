-- Sample for sf-lua-shell (OpenResty, lua-resty-shell, LuCI): must be caught on the marked
-- lines. A command line built from request data and run through the shell.
local shell = require("resty.shell")

local host = ngx.var.arg_host
os.execute("ping -c 1 " .. host) -- expect: sf-lua-shell

local args = ngx.req.get_uri_args()
local f = io.popen("nslookup " .. args.domain, "r") -- expect: sf-lua-shell

local ok, out = shell.run("tar -czf backup.tgz " .. ngx.req.get_body_data()) -- expect: sf-lua-shell

local function restart()
  local svc = luci.http.formvalue("service")
  return luci.sys.call("/etc/init.d/" .. svc .. " restart") -- expect: sf-lua-shell
end

return { f = f, ok = ok, out = out, restart = restart }
