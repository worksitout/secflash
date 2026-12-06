# Sample for sf-cr-shell (Kemal): must be caught on the marked lines. A command line built from
# what the request carries, run through the shell or as the program itself.
require "kemal"

get "/ping" do |env|
  host = env.params.query["host"]
  system("ping -c 1 #{host}") # expect: sf-cr-shell
end

post "/convert" do |env|
  name = env.params.body["name"].as(String)
  Process.run("convert #{name} out.png", shell: true) # expect: sf-cr-shell
  Process.run("sh", ["-c", "gzip " + name]) # expect: sf-cr-shell
  tool = env.request.headers["X-Tool"]
  Process.run(tool, ["--version"]) # expect: sf-cr-shell
end
