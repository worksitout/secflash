# Sample for sf-ex-xss: must stay quiet. The value is escaped first, or left to the template.
defmodule ShopWeb.GreetingController do
  use ShopWeb, :controller

  import Phoenix.HTML

  def hello(conn, %{"name" => name}) do
    {:safe, escaped} = html_escape(name)
    html(conn, "<h1>Hello #{escaped}</h1>")
  end

  def note(conn, params) do
    render(conn, :note, note: params["note"])
  end

  def count(conn, %{"n" => n}) do
    html(conn, "<b>#{String.to_integer(n)}</b>")
  end

  def plain(conn, %{"name" => name}) do
    text(conn, "Hello #{name}")
    json(conn, %{name: name})
  end

  def fixed(conn, _params) do
    html(conn, "<hr>")
    render(conn, :line, line: raw("<hr>"))
  end
end
