# Sample for own-rb-csrf: the forgery check is skipped or weakened in a browser controller.
class AccountsController < ApplicationController
  skip_before_action :verify_authenticity_token # expect: own-rb-csrf

  def update
    current_user.update(email: params[:email])
    redirect_to account_path
  end
end

class PagesController < ActionController::Base
  protect_from_forgery with: :null_session # expect: own-rb-csrf-null
end
