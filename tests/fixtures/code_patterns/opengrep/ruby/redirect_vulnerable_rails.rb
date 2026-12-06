# Sample for sf-rb-redirect (Rails): must be caught on the marked lines.
class SessionsController < ApplicationController
  def create
    redirect_to params[:return_to] # expect: sf-rb-redirect
  end

  def destroy
    target = params[:next] || cookies[:last_page]
    redirect_to(target, status: :see_other) # expect: sf-rb-redirect
  end

  def jump
    redirect_to params[:host] + "/welcome" # expect: sf-rb-redirect
  end
end
