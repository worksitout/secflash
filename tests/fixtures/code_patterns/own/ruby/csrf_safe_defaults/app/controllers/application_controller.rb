# Careful version: no protect_from_forgery call here, because the app's config loads the 7.1
# defaults, which switch the forgery check on for every controller.
class ApplicationController < ActionController::Base
  before_action :require_login

  private

  def require_login
    redirect_to login_path unless session[:member_id]
  end
end
