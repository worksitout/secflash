# Careful version: the check is on; only a signed webhook is let through, by name.
class ApplicationController < ActionController::Base
  protect_from_forgery with: :exception
end

class HooksController < ApplicationController
  skip_before_action :verify_authenticity_token, if: :signed_webhook?

  def create
    head :no_content
  end
end
