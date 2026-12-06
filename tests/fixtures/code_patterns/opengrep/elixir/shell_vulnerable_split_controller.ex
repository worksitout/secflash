# Sample for sf-ex-shell, first half of a two-file case (Phoenix): the parameter is read here
# and handed on. The command runs in shell_vulnerable_split_service.ex, where it must be caught.
defmodule ShopWeb.HostController do
  use ShopWeb, :controller

  alias Shop.HostCheck

  def ping(conn, %{"host" => host}) do
    HostCheck.ping(host)
    send_resp(conn, 204, "")
  end
end
