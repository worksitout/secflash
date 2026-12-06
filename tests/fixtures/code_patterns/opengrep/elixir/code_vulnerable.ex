# Sample for sf-ex-code (Phoenix): must be caught on the marked lines.
defmodule ShopWeb.CalcController do
  use ShopWeb, :controller

  def run(conn, %{"formula" => formula}) do
    {value, _binding} = Code.eval_string(formula) # expect: sf-ex-code
    json(conn, value)
  end

  def render_note(conn, params) do
    html = EEx.eval_string(params["template"], name: "you") # expect: sf-ex-code
    Code.eval_file(params["script"]) # expect: sf-ex-code
    text(conn, html)
  end
end
