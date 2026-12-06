-- Sample for sf-lua-path (OpenResty, LuaFileSystem): must be caught on the marked lines. A file
-- name from the request joined to a folder, and an internal location picked by the request.
local lfs = require("lfs")

local uploads = "/srv/uploads/"
local args = ngx.req.get_uri_args()
local f = io.open(uploads .. args.file, "rb") -- expect: sf-lua-path

os.remove(uploads .. ngx.var.arg_name) -- expect: sf-lua-path

for entry in lfs.dir(uploads .. ngx.var.arg_folder) do -- expect: sf-lua-path
  ngx.say(entry)
end

return ngx.exec("/internal/" .. ngx.var.arg_page) -- expect: sf-lua-path
