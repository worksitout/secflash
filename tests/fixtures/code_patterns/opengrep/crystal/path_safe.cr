# Sample for sf-cr-path: must not be caught. Only the last part of the name is kept, the name is a
# number, or the path is fixed.
require "kemal"

get "/files" do |env|
  name = File.basename(env.params.query["name"])
  File.read("/srv/files/#{name}")
end

get "/reports/:id" do |env|
  id = env.params.url["id"].to_i64
  send_file env, "reports/#{id}.pdf"
end

get "/about" do |env|
  File.read("public/about.html")
end
