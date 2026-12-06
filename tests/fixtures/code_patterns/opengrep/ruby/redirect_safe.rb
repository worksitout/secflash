# Sample for sf-rb-redirect: must stay quiet. The address is the app's own; the visitor fills in
# a part of the path, a route's id or a flash message.
class SessionsController < ApplicationController
  PAGES = %w[/ /account /orders].freeze

  def create
    redirect_to "/items/#{params[:id]}"
    redirect_to item_path(params[:id])
    redirect_to items_url(page: params[:page])
    redirect_to action: params[:step]
    redirect_to root_path, notice: params[:message]
    redirect_to url_for(controller: "items", id: params[:id])
    redirect_to URI.parse(params[:return_to]).path
  end

  def back
    target = params[:next]
    target = "/" unless PAGES.include?(target)
    redirect_to target
  end
end
