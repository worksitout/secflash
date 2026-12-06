# Sample for sf-rb-sql: must stay quiet. Values travel as bound parameters, hashes or numbers.
class UsersController < ApplicationController
  SORTS = %w[name created_at].freeze

  def index
    @by_name = User.where("name = ?", params[:name])
    @by_hash = User.where(name: params[:name])
    @by_braces = User.where({ name: params[:name] })
    @by_list = User.where(["name = ? AND role = ?", params[:name], params[:role]])
    @named = User.where("name = :name", name: params[:name])
    @like = User.where("name LIKE ?", "%#{params[:q]}%")
    @page = User.where("id > #{params[:after].to_i}")
    @limit = User.order("id").limit(Integer(params[:limit]))
    @mine = User.where(user_params)
    @quoted = User.where("name = #{User.connection.quote(params[:name])}")
    @clean = User.where(User.sanitize_sql(["name = ?", params[:name]]))
  end

  def sorted
    sort = params[:sort]
    sort = "name" unless SORTS.include?(sort)
    @users = User.order("#{sort} asc")
  end

  # A service object's execute is not a database call.
  def create
    CreateUser.new(current_user).execute(params[:user])
    Report.fetch(params[:id])
  end

  # Not request data: the value comes from the app's own settings.
  def settings
    table = Rails.configuration.x.tenant_table
    @rows = User.find_by_sql("SELECT * FROM #{table}")
  end

  private

  def user_params
    params.require(:user).permit(:name, :role)
  end
end
