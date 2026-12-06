-- Sample for sf-lua-sql: must not be caught. Quoted by the driver, a number, Lapis's ? marks
-- with the value handed over, and SQL with only the app's own text.
local mysql = require("resty.mysql")
local conn = mysql:new()
local db = require("lapis.db")

local args = ngx.req.get_uri_args()
local name = args.name
conn:query("SELECT * FROM products WHERE name = " .. ngx.quote_sql_str(name))

local id = tonumber(args.id)
conn:query("SELECT * FROM products WHERE id = " .. id)

db.query("SELECT * FROM products WHERE name = ?", name)
db.select("* FROM products WHERE name = ?", name)
db.query("SELECT * FROM products WHERE name = " .. db.escape_literal(name))

local count = conn:query("SELECT count(*) FROM products")

return count
