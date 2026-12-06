# Sample for sf-ex-atom (Phoenix, LiveView): must be caught on the marked lines.
defmodule ShopWeb.FilterController do
  use ShopWeb, :controller

  def index(conn, %{"sort" => sort} = params) do
    field = String.to_atom(sort) # expect: sf-ex-atom
    keys = Enum.map(Map.keys(params), fn key -> String.to_atom(key) end) # expect: sf-ex-atom
    json(conn, [field, keys])
  end
end

defmodule ShopWeb.BoardLive do
  use ShopWeb, :live_view

  def handle_event("sort", %{"by" => by}, socket) do
    {:noreply, assign(socket, :sort, :erlang.binary_to_atom(by, :utf8))} # expect: sf-ex-atom
  end
end
