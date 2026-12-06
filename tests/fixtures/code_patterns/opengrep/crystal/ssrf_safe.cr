# Sample for sf-cr-ssrf: must not be caught. A fixed host with the value encoded into its path, a
# number, or a fixed address.
require "kemal"
require "http/client"

get "/user" do |env|
  name = URI.encode_path_segment(env.params.query["name"])
  HTTP::Client.get("https://api.example.com/users/#{name}").body
end

get "/page" do |env|
  page = env.params.query["page"].to_i
  HTTP::Client.get("https://api.example.com/items?page=#{page}").body
end

get "/status" do |env|
  HTTP::Client.get("https://status.example.com/").body
end
