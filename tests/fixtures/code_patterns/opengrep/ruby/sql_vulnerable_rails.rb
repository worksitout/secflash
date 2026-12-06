# Sample for sf-rb-sql (Rails, ActiveRecord): must be caught on the marked lines.
class UsersController < ApplicationController
  def index
    @users = User.where("name = '#{params[:name]}'") # expect: sf-rb-sql
    @sorted = User.order("#{params[:sort]} desc") # expect: sf-rb-sql
    @picked = User.order(params[:sort]) # expect: sf-rb-sql
    @active = User.active.where("role = '" + params[:role] + "'").limit(10) # expect: sf-rb-sql
  end

  def report
    sql = "SELECT * FROM users WHERE email = '#{params[:email]}'"
    @rows = User.find_by_sql(sql) # expect: sf-rb-sql
    agent = request.headers["User-Agent"]
    ActiveRecord::Base.connection.execute("INSERT INTO hits (ua) VALUES ('#{agent}')") # expect: sf-rb-sql
    @total = Order.where("status = '%s'" % cookies[:status]).count # expect: sf-rb-sql
  end

  # Crosses a method inside this file (--taint-intrafile).
  def search
    @found = lookup(params[:q])
  end

  private

  def lookup(term)
    User.where("name LIKE '%#{term}%'") # expect: sf-rb-sql
  end
end
