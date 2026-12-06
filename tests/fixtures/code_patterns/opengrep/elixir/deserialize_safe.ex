# Sample for sf-ex-deserialize: must stay quiet. The :safe option, a safe loader, or the app's
# own data.
defmodule ShopWeb.ImportController do
  use ShopWeb, :controller

  def restore(conn, %{"cart" => cart}) do
    term = :erlang.binary_to_term(Base.decode64!(cart), [:safe])
    other = Plug.Crypto.non_executable_binary_to_term(Base.decode64!(cart), [:safe])
    data = Jason.decode!(cart)
    json(conn, inspect({term, other, data}))
  end

  def cached(conn, _params) do
    term = :erlang.binary_to_term(File.read!("priv/cache/report.bin"))
    stored = :erlang.binary_to_term(Shop.Cache.get("report"))
    json(conn, inspect({term, stored}))
  end
end
