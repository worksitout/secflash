# Sample for own-ex-xss across files: must not be caught. The request's name is printed escaped;
# what is printed raw is HTML the app makes itself.
defmodule ShopWeb.PageController do
  use ShopWeb, :controller

  def show(conn, %{"name" => name}) do
    render(conn, :show, name: name, banner: Shop.Banners.current_html())
  end
end
