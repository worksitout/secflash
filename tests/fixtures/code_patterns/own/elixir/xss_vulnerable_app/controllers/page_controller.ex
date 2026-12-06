# Sample for own-ex-xss across files (Phoenix 1.7): the controller fills the assigns from the
# request that page_html/show.html.heex and page_html/greet.html.heex print raw.
defmodule ShopWeb.PageController do
  use ShopWeb, :controller

  def show(conn, %{"name" => name}) do
    render(conn, :show, name: name, title: "Shop")
  end

  def greet(conn, params) do
    greeting = params["greeting"]

    conn
    |> assign(:greeting, greeting)
    |> render(:greet)
  end
end
