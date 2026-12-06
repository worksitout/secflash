# Sample for own-rb-csrf-unset: the base controller never switches the forgery check on, and
# the app's config (config/application.rb beside it) loads no defaults that would.
class ApplicationController < ActionController::Base # expect: own-rb-csrf-unset
  before_action :require_login

  # protect_from_forgery with: :exception

  private

  def require_login
    redirect_to login_path unless session[:member_id]
  end
end
