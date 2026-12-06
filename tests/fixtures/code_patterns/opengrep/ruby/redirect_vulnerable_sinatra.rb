# Sample for sf-rb-redirect (Sinatra): must be caught on the marked lines.
require "sinatra"

get "/go" do
  redirect params[:url] # expect: sf-rb-redirect
end

post "/login" do
  back = params["back"]
  redirect(back, 303) # expect: sf-rb-redirect
end
