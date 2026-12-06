# Sample for sf-ex-deserialize (Phoenix): must be caught on the marked lines.
defmodule ShopWeb.ImportController do
  use ShopWeb, :controller

  def restore(conn, %{"cart" => cart}) do
    term = :erlang.binary_to_term(Base.decode64!(cart)) # expect: sf-ex-deserialize
    json(conn, inspect(term))
  end

  def raw(conn, _params) do
    {:ok, body, conn} = Plug.Conn.read_body(conn)
    term = :erlang.binary_to_term(body, []) # expect: sf-ex-deserialize
    cookie = conn.req_cookies["prefs"] |> Base.decode64!() |> :erlang.binary_to_term() # expect: sf-ex-deserialize
    json(conn, inspect({term, cookie}))
  end
end
