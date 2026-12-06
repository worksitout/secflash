# Sample for sf-ex-sql (Phoenix, Ecto): must be caught on the marked lines.
defmodule ShopWeb.UserController do
  use ShopWeb, :controller

  alias Ecto.Adapters.SQL
  alias Shop.Repo

  def show(conn, %{"id" => id}) do
    {:ok, result} = Repo.query("SELECT * FROM users WHERE id = #{id}") # expect: sf-ex-sql
    json(conn, result.rows)
  end

  def index(conn, params) do
    name = params["name"]
    sql = "SELECT * FROM users WHERE name = '" <> name <> "'"
    rows = Ecto.Adapters.SQL.query!(Repo, sql, []) # expect: sf-ex-sql
    sorted = SQL.query!(Repo, "SELECT * FROM users ORDER BY #{params["sort"]}", []) # expect: sf-ex-sql
    json(conn, [rows.rows, sorted.rows])
  end

  def log(conn, _params) do
    [agent | _] = get_req_header(conn, "user-agent")
    Repo.query!("INSERT INTO hits (agent) VALUES ('#{agent}')") # expect: sf-ex-sql
    "SELECT * FROM hits WHERE q = '#{conn.query_params["q"]}'" |> Repo.query!() # expect: sf-ex-sql
    send_resp(conn, 204, "")
  end

  # Crosses a function inside this file (--taint-intrafile).
  def search(conn, %{"q" => q}) do
    json(conn, find(q))
  end

  defp find(term) do
    Repo.query!("SELECT * FROM items WHERE title LIKE '%#{term}%'").rows # expect: sf-ex-sql
  end
end
