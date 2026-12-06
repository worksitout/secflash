# Sample for sf-rb-massassign (Rails): must be caught on the marked lines.
class AccountsController < ApplicationController
  def create
    @user = User.new(params.permit!) # expect: sf-rb-massassign
    @profile = Profile.create(params[:profile].permit!) # expect: sf-rb-massassign
  end

  def update
    @user.update(params.require(:user).permit!) # expect: sf-rb-massassign
  end
end
