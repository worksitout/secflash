# Sample for sf-ex-xss (Phoenix): must be caught on the marked lines.
defmodule ShopWeb.GreetingController do
  use ShopWeb, :controller

  import Phoenix.HTML

  def hello(conn, %{"name" => name}) do
    html(conn, "<h1>Hello #{name}</h1>") # expect: sf-ex-xss
  end

  def note(conn, params) do
    render(conn, :note, note: raw(params["note"])) # expect: sf-ex-xss
  end

  def badge(conn, params) do
    render(conn, :badge, badge: {:safe, "<b>" <> params["label"] <> "</b>"}) # expect: sf-ex-xss
  end
end
