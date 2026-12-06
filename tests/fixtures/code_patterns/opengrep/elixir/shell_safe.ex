# Sample for sf-ex-shell: must stay quiet. A fixed program gets its arguments as a list, or a
# number is pasted in.
defmodule ShopWeb.ToolController do
  use ShopWeb, :controller

  def convert(conn, %{"file" => file}) do
    {out, _} = System.cmd("convert", [file, "out.png"])
    {log, _} = System.cmd("git", ["log", "-n", conn.params["count"]])
    seconds = String.to_integer(conn.params["seconds"])
    System.shell("sleep #{seconds}")
    text(conn, out <> log)
  end

  # Not request data.
  def backup(conn, _params) do
    target = Application.fetch_env!(:shop, :backup_path)
    System.shell("pg_dump shop > #{target}")
    :os.cmd(~c"uptime")
    text(conn, "ok")
  end
end
