# Sample for sf-ex-redirect: must stay quiet. to: only takes a path on this site, the address
# starts with the app's own words, or the value is checked against a list.
defmodule ShopWeb.SessionController do
  use ShopWeb, :controller

  @pages ["https://docs.example.com", "https://status.example.com"]

  def create(conn, %{"return_to" => return_to}) do
    redirect(conn, to: return_to)
  end

  def show(conn, %{"id" => id}) do
    redirect(conn, external: "https://docs.example.com/items/#{id}")
  end

  def leave(conn, %{"page" => page}) do
    if page in @pages do
      redirect(conn, external: page)
    else
      redirect(conn, to: "/")
    end
  end

  def home(conn, _params) do
    redirect(conn, external: Application.fetch_env!(:shop, :home_url))
  end
end
