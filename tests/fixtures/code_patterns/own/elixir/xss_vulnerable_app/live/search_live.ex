# Sample for own-ex-xss across files (LiveView): handle_params puts the query from the address
# into an assign that search_live.html.heex prints raw.
defmodule ShopWeb.SearchLive do
  use ShopWeb, :live_view

  def mount(_params, _session, socket), do: {:ok, assign(socket, query: "", results: [])}

  def handle_params(%{"q" => q}, _uri, socket) do
    {:noreply, assign(socket, query: q)}
  end
end
