# Sample for sf-cr-xss: must not be caught. Escaped first, sent as JSON or plain text, a number, or
# text with no HTML.
require "kemal"

get "/search" do |env|
  q = HTML.escape(env.params.query["q"])
  "<html><body><h1>Results for #{q}</h1></body></html>"
end

get "/api/search" do |env|
  env.response.content_type = "application/json"
  q = env.params.query["q"]
  "{\"html\": \"<b>#{q}</b>\"}"
end

get "/page" do |env|
  page = env.params.query["page"].to_i
  "<p>Page #{page}</p>"
end

get "/plain" do |env|
  env.response.content_type = "text/plain"
  "<you said> #{env.params.query["q"]}"
end

get "/count" do |env|
  env.params.query["n"].to_i
end

get "/api/echo" do |env|
  env.response.content_type = "application/json"
  env.params.query["q"]
end

get "/api/items" do |env|
  env.json({"q" => env.params.query["q"]})
end

get "/next" do |env|
  env.redirect "/home"
end

get "/data" do |env|
  {query: env.params.query["q"]}.to_json
end
