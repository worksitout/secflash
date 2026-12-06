# Sample for sf-cr-redirect: must not be caught. Only the path of the address is kept, the target
# is one of the app's own actions, or a fixed path.
require "kemal"

get "/login" do |env|
  env.redirect URI.parse(env.params.query["next"]).path
end

class SignIns::Back < BrowserAction
  post "/sign_in" do
    redirect to: Home::Index
  end
end

get "/watch" do |env|
  env.redirect "/watch?v=" + env.params.query["v"]
end

get "/embed/:id" do |env|
  url = "/embed/#{env.params.url["id"]}"
  env.redirect url
end

get "/watch/:id" do |env|
  url = "/watch?v=#{env.params.url["id"]}"
  url += "&#{env.params.query}"
  env.redirect url
end

get "/feed" do |env|
  env.redirect "#{HOST_URL}/feed?#{env.params.query}"
end

get "/back" do |env|
  env.redirect(env.request.headers["Referer"]? || "/")
end

get "/home" do |env|
  env.redirect "/"
end
