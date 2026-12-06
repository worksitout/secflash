# Careful version: an API controller answers to tokens, not to a browser's cookies.
module Api
  class OrdersController < ActionController::API
    skip_before_action :verify_authenticity_token, raise: false

    def index
      render json: Order.all
    end
  end
end
