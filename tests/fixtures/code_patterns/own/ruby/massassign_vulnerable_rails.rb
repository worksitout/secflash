# Sample for the own-rb-massassign rules (Rails): the list of allowed fields is switched off.
class UsersController < ApplicationController
  def create
    @user = User.new(user_params)
    @user.save
  end

  def update
    @user = User.find(params[:id])
    @user.update(params[:user]) # expect: own-rb-massassign-raw
  end

  def update_admin
    user = User.find_by(id: params[:admin_id])
    attrs = params[:user].to_unsafe_h if params[:user].respond_to?(:to_unsafe_h)
    kept = attrs.reject { |k, _| k == "password" }
    user.update(kept) # expect: own-rb-massassign
  end

  private

  def user_params
    params.require(:user).permit! # expect: own-rb-massassign
  end
end
