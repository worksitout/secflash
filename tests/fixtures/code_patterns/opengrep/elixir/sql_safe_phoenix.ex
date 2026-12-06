# Sample for sf-ex-sql: must stay quiet. Values are bound, numbers, or checked against a list.
defmodule ShopWeb.UserController do
  use ShopWeb, :controller

  import Ecto.Query

  alias Shop.Repo
  alias Shop.User

  @sorts ["name", "inserted_at"]

  def show(conn, %{"id" => id}) do
    {:ok, result} = Repo.query("SELECT * FROM users WHERE id = $1", [id])
    user = Repo.get(User, id)
    json(conn, [result.rows, user])
  end

  def index(conn, params) do
    page = String.to_integer(params["page"])
    rows = Repo.query!("SELECT * FROM users LIMIT 20 OFFSET #{page * 20}")
    named = Repo.all(from u in User, where: u.name == ^params["name"])
    json(conn, [rows.rows, named])
  end

  def sorted(conn, %{"sort" => sort}) do
    if sort in @sorts do
      json(conn, Repo.query!("SELECT * FROM users ORDER BY #{sort}").rows)
    else
      send_resp(conn, 400, "")
    end
  end

  # A plug's options are the app's own, not request data.
  def call(conn, opts) do
    Repo.query!("SELECT * FROM #{opts[:table]}")
    conn
  end

  # Not a controller action: the second argument is whatever the caller hands in.
  def count(repo, table) do
    repo.query!("SELECT count(*) FROM #{table}")
  end
end
