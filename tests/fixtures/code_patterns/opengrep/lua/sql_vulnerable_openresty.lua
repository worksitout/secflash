-- Sample for sf-lua-sql (OpenResty with lua-resty-mysql and pgmoon): must be caught on the
-- marked lines. Request data joined into SQL text with .. and string.format.
local mysql = require("resty.mysql")
local pgmoon = require("pgmoon")

local db = mysql:new()
local pg = pgmoon.new({ host = "127.0.0.1", database = "shop" })

local args = ngx.req.get_uri_args()
local name = args.name
local res = db:query("SELECT * FROM products WHERE name = '" .. name .. "'") -- expect: sf-lua-sql

local tag = ngx.var.arg_tag
local sql = string.format("SELECT * FROM products WHERE tag = '%s'", tag)
db:query(sql) -- expect: sf-lua-sql

local function rename()
  ngx.req.read_body()
  local form = ngx.req.get_post_args()
  return pg:query("UPDATE pages SET title = '" .. form["title"] .. "' WHERE id = 1") -- expect: sf-lua-sql
end

local order = ngx.req.get_headers()["x-order"]
db:send_query("SELECT * FROM products ORDER BY " .. order) -- expect: sf-lua-sql

return { res = res, rename = rename }
