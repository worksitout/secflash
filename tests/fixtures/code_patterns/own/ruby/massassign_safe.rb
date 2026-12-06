# Careful version: the fields a visitor may set are listed.
class UsersController < ApplicationController
  def create
    @user = User.new(user_params)
    @user.save
  end

  def show
    @user = User.find(params[:id])
  end

  def rename
    user = User.find(params[:id])
    kept = user_params.reject { |k, _| k == "email" }
    user.update(kept)
  end

  private

  def user_params
    params.require(:user).permit(:name, :email)
  end
end
