# Sample for sf-ex-ssrf (Phoenix): must be caught on the marked lines.
defmodule ShopWeb.PreviewController do
  use ShopWeb, :controller

  def show(conn, %{"url" => url}) do
    {:ok, page} = HTTPoison.get(url) # expect: sf-ex-ssrf
    text(conn, page.body)
  end

  def avatar(conn, params) do
    image = Req.get!(params["avatar_url"]) # expect: sf-ex-ssrf
    other = Req.get!(url: params["other_url"]) # expect: sf-ex-ssrf
    piped = params["feed"] |> HTTPoison.get!() # expect: sf-ex-ssrf
    text(conn, image.body <> other.body <> piped.body)
  end

  def hook(conn, params) do
    target = "http://#{params["host"]}/hook"
    {:ok, _} = Tesla.post(target, "{}") # expect: sf-ex-ssrf
    request = Finch.build(:get, conn.query_params["callback"]) # expect: sf-ex-ssrf
    Finch.request(request, Shop.Finch)
    send_resp(conn, 204, "")
  end
end
