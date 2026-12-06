# Sample for sf-ex-path (Phoenix): must be caught on the marked lines.
defmodule ShopWeb.FileController do
  use ShopWeb, :controller

  def show(conn, %{"path" => path}) do
    send_file(conn, 200, path) # expect: sf-ex-path
  end

  def download(conn, %{"name" => name}) do
    send_download(conn, {:file, Path.join("uploads", name)}) # expect: sf-ex-path
  end

  def read(conn, params) do
    text = File.read!("docs/#{params["page"]}.md") # expect: sf-ex-path
    {:ok, log} = File.read(Path.join("logs", params["log"])) # expect: sf-ex-path
    text(conn, text <> log)
  end

  def remove(conn, params) do
    File.rm!(Path.join("uploads", params["name"])) # expect: sf-ex-path
    File.write("notes/" <> params["title"], params["text"]) # expect: sf-ex-path
    send_resp(conn, 204, "")
  end
end
