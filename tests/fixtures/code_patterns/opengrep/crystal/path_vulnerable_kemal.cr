# Sample for sf-cr-path (Kemal): must be caught on the marked lines. A file name from the request
# used as a path.
require "kemal"

get "/files" do |env|
  name = env.params.query["name"]
  File.read("/srv/files/#{name}") # expect: sf-cr-path
end

get "/download/:file" do |env|
  send_file env, "uploads/" + env.params.url["file"] # expect: sf-cr-path
end

delete "/files" do |env|
  FileUtils.rm_rf(env.params.json["dir"].as(String)) # expect: sf-cr-path
end
