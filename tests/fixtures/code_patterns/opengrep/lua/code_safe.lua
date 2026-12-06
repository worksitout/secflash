-- Sample for sf-lua-code: must not be caught. Fixed code and modules, a Redis script with the
-- value handed over as an argument, and a template file chosen by the app.
local redis = require("resty.redis")
local template = require("resty.template")
local cjson = require("cjson")

local args = ngx.req.get_uri_args()
local data = cjson.decode(ngx.req.get_body_data())

local red = redis:new()
red:eval("return redis.call('get', KEYS[1])", 1, args.key)

local view = template.compile("views/page.html")
local fn = load("return 1 + 1")

return { data = data, view = view, fn = fn }
