# Sample for sf-cr-sql (Kemal, crystal-db): must be caught on the marked lines. SQL text built
# from what the request carries.
require "kemal"
require "db"

get "/users" do |env|
  name = env.params.query["name"]
  DB_CONN.query_all("SELECT id FROM users WHERE name = '#{name}'") # expect: sf-cr-sql
end

get "/orders/:id" do |env|
  sql = "SELECT * FROM orders WHERE id = " + env.params.url["id"]
  DB_CONN.query_one?(sql) # expect: sf-cr-sql
end

post "/notes" do |env|
  body = env.params.body["text"].as(String)
  DB_CONN.exec("INSERT INTO notes (text) VALUES ('#{body}')") # expect: sf-cr-sql
end
