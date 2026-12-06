# Sample for sf-ex-ssrf: must stay quiet. The host is fixed, or checked against a list.
defmodule ShopWeb.PreviewController do
  use ShopWeb, :controller

  @hosts ["https://feeds.example.com", "https://cdn.example.com"]

  def show(conn, %{"id" => id}) do
    {:ok, user} = HTTPoison.get("https://api.example.com/users/#{id}")
    repo = Req.get!("https://api.example.com/repos/" <> conn.params["name"])
    status = Req.get!(url: "https://status.example.com/")
    text(conn, user.body <> repo.body <> status.body)
  end

  def feed(conn, %{"base" => base}) do
    if base in @hosts do
      text(conn, HTTPoison.get!(base).body)
    else
      send_resp(conn, 400, "")
    end
  end

  def hook(conn, %{"url" => url}) do
    if allowed_url?(url) do
      Tesla.post(url, "{}")
    end

    send_resp(conn, 204, "")
  end

  def login_server(conn, %{"server" => server}) do
    if authorized_login_server?(server) do
      Tesla.get(server <> "/oauth/token")
    end

    send_resp(conn, 204, "")
  end

  # A record looked up by the request's id holds stored data, not this request.
  def avatar(conn, %{"id" => id}) do
    user = Shop.Accounts.get_user!(id)
    text(conn, HTTPoison.get!(user.avatar_url).body)
  end

  # The body is request data, the address is not.
  def forward(conn, params) do
    HTTPoison.post!("https://hooks.example.com/in", Jason.encode!(params))
    send_resp(conn, 204, "")
  end
end
