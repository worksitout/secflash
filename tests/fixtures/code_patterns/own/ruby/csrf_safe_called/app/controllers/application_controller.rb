# Careful version: an older app without the framework defaults, whose base controller
# switches the forgery check on itself.
class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception
  before_action :require_login

  private

  def require_login
    redirect_to login_path unless session[:member_id]
  end
end
