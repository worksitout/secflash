# Sample for sf-ex-shell (Phoenix): must be caught on the marked lines.
defmodule ShopWeb.ToolController do
  use ShopWeb, :controller

  def convert(conn, %{"file" => file}) do
    {out, _} = System.shell("convert #{file} out.png") # expect: sf-ex-shell
    listing = :os.cmd(String.to_charlist("ls " <> conn.params["dir"])) # expect: sf-ex-shell
    text(conn, out <> to_string(listing))
  end

  def run(conn, params) do
    {out, _} = System.cmd(params["tool"], ["--version"]) # expect: sf-ex-shell
    {grep, _} = System.cmd("sh", ["-c", "grep #{params["q"]} app.log"]) # expect: sf-ex-shell
    port = Port.open({:spawn, "tail -f " <> params["log"]}, [:binary]) # expect: sf-ex-shell
    text(conn, out <> grep <> inspect(port))
  end
end
