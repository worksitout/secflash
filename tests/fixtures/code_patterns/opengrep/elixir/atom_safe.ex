# Sample for sf-ex-atom: must stay quiet. Only atoms that already exist, or a checked value.
defmodule ShopWeb.FilterController do
  use ShopWeb, :controller

  @fields ["name", "price"]

  def index(conn, %{"sort" => sort}) do
    field = String.to_existing_atom(sort)
    json(conn, field)
  end

  def pick(conn, %{"field" => field}) do
    if field in @fields do
      json(conn, String.to_atom(field))
    else
      send_resp(conn, 400, "")
    end
  end

  # Not request data.
  def env(conn, _params) do
    json(conn, String.to_atom(System.get_env("SHOP_MODE", "prod")))
  end
end
