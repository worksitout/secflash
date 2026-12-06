# Sample for sf-cr-xss (Kemal, Lucky): must be caught on the marked lines. What the request carries
# put into HTML with no escaping: a handler's answer, a heredoc, Kemal's response, Lucky's raw.
require "kemal"

get "/search" do |env|
  q = env.params.query["q"]
  "<html><body><h1>Results for #{q}</h1></body></html>" # expect: sf-cr-xss
end

get "/hello" do |env|
  name = env.request.cookies["name"].value
  <<-HTML # expect: sf-cr-xss
  <div class="greeting">Hello #{name}</div>
  HTML
end

post "/echo" do |env|
  env.response.print "<p>" + env.params.body["text"].as(String) + "</p>" # expect: sf-cr-xss
end

get "/echo" do |env|
  env.params.query.fetch("q", "") # expect: sf-cr-xss
end

get "/agent" do |env|
  Base64.decode_string(env.request.headers["X-Data"]? || "") # expect: sf-cr-xss
end

class Profiles::Show < BrowserAction
  get "/profile" do
    bio = params.get(:bio)
    raw bio # expect: sf-cr-xss
  end
end
