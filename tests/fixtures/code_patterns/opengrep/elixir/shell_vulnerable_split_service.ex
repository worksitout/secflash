# Sample for sf-ex-shell, second half of a two-file case: nothing here reads a visitor's input.
# The host comes from shell_vulnerable_split_controller.ex, and the marked line must be caught.
defmodule Shop.HostCheck do
  def ping(host) do
    {out, _} = System.shell("ping -c 1 #{host}") # expect: sf-ex-shell
    out
  end
end
