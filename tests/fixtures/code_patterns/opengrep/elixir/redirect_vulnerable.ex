# Sample for sf-ex-redirect (Phoenix): must be caught on the marked lines.
defmodule ShopWeb.SessionController do
  use ShopWeb, :controller

  def create(conn, %{"return_to" => return_to}) do
    redirect(conn, external: return_to) # expect: sf-ex-redirect
  end

  def delete(conn, params) do
    target = params["next"] || "/"
    conn |> clear_session() |> redirect(external: target) # expect: sf-ex-redirect
  end

  def jump(conn, _params) do
    redirect(conn, external: conn.query_params["url"] <> "/welcome") # expect: sf-ex-redirect
  end
end
