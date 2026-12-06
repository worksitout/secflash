# Sample for sf-ex-code: must stay quiet. The code is the app's own; the request only fills in
# a value.
defmodule ShopWeb.CalcController do
  use ShopWeb, :controller

  def run(conn, %{"x" => x}) do
    {value, _binding} = Code.eval_string("a * 2", a: String.to_integer(x))
    json(conn, value)
  end

  def render_note(conn, params) do
    html = EEx.eval_string("Hello <%= name %>", name: params["name"])
    text(conn, html)
  end
end
