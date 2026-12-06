# Sample for sf-cr-shell, first half of a two-file case: the request is read here and handed on.
# The command is built in shell_vulnerable_split_service.cr, where the line must be caught.
require "kemal"

get "/report" do |env|
  title = env.params.query["title"]
  Reports.render(title)
end
