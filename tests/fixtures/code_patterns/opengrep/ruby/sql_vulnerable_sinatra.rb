# Sample for sf-rb-sql (Sinatra, Sequel): must be caught on the marked lines.
require "sinatra"
require "sequel"

DB = Sequel.connect(ENV.fetch("DATABASE_URL"))

get "/items" do
  rows = DB.fetch("SELECT * FROM items WHERE kind = '#{params[:kind]}'").all # expect: sf-rb-sql
  rows.to_json
end

post "/items/clear" do
  DB.run("DELETE FROM items WHERE owner = '" + params["owner"] + "'") # expect: sf-rb-sql
  "ok"
end
