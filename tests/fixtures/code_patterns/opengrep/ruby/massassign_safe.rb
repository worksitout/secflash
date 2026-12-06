# Sample for sf-rb-massassign: must stay quiet. The fields are listed, or permit! is not written
# to a model.
class AccountsController < ApplicationController
  def create
    @user = User.new(user_params)
    @profile = Profile.create(params.require(:profile).permit(:bio, :city))
  end

  def index
    @filters = params.permit!.to_h.slice("page", "sort")
    @link = url_for(params.permit!.merge(page: 2))
  end

  private

  def user_params
    params.require(:user).permit(:name, :email)
  end
end
