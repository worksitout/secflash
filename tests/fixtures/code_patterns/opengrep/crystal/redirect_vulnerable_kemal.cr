# Sample for sf-cr-redirect (Kemal, Lucky, Amber): must be caught on the marked lines. The address
# of a redirect taken from the request.
require "kemal"

get "/login" do |env|
  env.redirect env.params.query["next"] # expect: sf-cr-redirect
end

get "/out" do |env|
  env.response.status_code = 302
  env.response.headers["Location"] = env.params.query["to"] # expect: sf-cr-redirect
end

class SignIns::Create < BrowserAction
  post "/sign_in" do
    redirect to: params.get(:return_to) # expect: sf-cr-redirect
  end
end

class SessionController < ApplicationController
  def create
    redirect_to params[:back] # expect: sf-cr-redirect
  end
end
