# Sample for sf-ex-path: must stay quiet. Only the file name is kept, the path is checked, or
# the file is looked up by a number.
defmodule ShopWeb.FileController do
  use ShopWeb, :controller

  @root Path.expand("uploads")

  def download(conn, %{"name" => name}) do
    send_download(conn, {:file, Path.join("uploads", Path.basename(name))})
  end

  def read(conn, %{"name" => name}) do
    path = Path.expand(name, @root)

    if String.starts_with?(path, @root) do
      text(conn, File.read!(path))
    else
      send_resp(conn, 403, "")
    end
  end

  def show(conn, %{"id" => id}) do
    doc = File.read!("docs/#{String.to_integer(id)}.md")
    upload = Shop.Repo.get!(Shop.Upload, id)
    send_file(conn, 200, upload.stored_path)
    text(conn, doc)
  end

  def note(conn, params) do
    File.write!("notes/latest.txt", params["text"])
    send_resp(conn, 204, "")
  end
end
