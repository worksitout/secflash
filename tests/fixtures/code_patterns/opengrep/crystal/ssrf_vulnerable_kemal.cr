# Sample for sf-cr-ssrf (Kemal): must be caught on the marked lines. The address of an outgoing
# request taken from the request.
require "kemal"
require "http/client"

get "/fetch" do |env|
  url = env.params.query["url"]
  HTTP::Client.get(url).body # expect: sf-cr-ssrf
end

post "/hook" do |env|
  target = env.params.json["callback"].as(String)
  Crest.post(target, form: {"ok" => "1"}) # expect: sf-cr-ssrf
end
