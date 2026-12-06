# Sample for sf-cr-sql: must not be caught. Values handed over as parameters, a number read out of
# the text, a fixed query, and a typed Avram query.
require "kemal"
require "db"

get "/users" do |env|
  name = env.params.query["name"]
  DB_CONN.query_all("SELECT id FROM users WHERE name = $1", name)
end

get "/orders/:id" do |env|
  id = env.params.url["id"].to_i64
  DB_CONN.query_one?("SELECT * FROM orders WHERE id = #{id}")
end

get "/views" do |env|
  name = "view_#{Digest::SHA256.new.update(env.params.query["email"]).hexfinal}"
  DB_CONN.exec("REFRESH MATERIALIZED VIEW #{name}")
end

get "/events" do |env|
  Event.query.where({queue_name: env.params.query["queue"]})
end

get "/count" do |env|
  DB_CONN.scalar("SELECT count(*) FROM users")
end

class Users::Search < BrowserAction
  get "/users" do
    users = UserQuery.new.name(params.get(:name))
    html IndexPage, users: users
  end
end
