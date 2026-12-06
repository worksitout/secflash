-- Sample for sf-lua-code (OpenResty, lua-resty-redis, lua-resty-template): must be caught on
-- the marked lines. Request data compiled and run as Lua, or as a Redis script or template.
local redis = require("resty.redis")
local template = require("resty.template")

local args = ngx.req.get_uri_args()
local fn = loadstring(args.expr) -- expect: sf-lua-code
local calc = load("return " .. ngx.var.arg_sum) -- expect: sf-lua-code

local plugin = ngx.var.arg_plugin
local mod = require("plugins." .. plugin) -- expect: sf-lua-code

local red = redis:new()
red:eval("return redis.call('get', '" .. args.key .. "')", 0) -- expect: sf-lua-code

local view = template.compile(ngx.req.get_body_data()) -- expect: sf-lua-code

return { fn = fn, calc = calc, mod = mod, view = view }
