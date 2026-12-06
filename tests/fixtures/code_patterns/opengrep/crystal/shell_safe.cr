# Sample for sf-cr-shell: must not be caught. The value is one argument of a fixed program (no
# shell), a number, quoted for the shell, or the command is fixed.
require "kemal"

get "/ping" do |env|
  host = env.params.query["host"]
  Process.run("ping", ["-c", "1", host])
  system("nslookup", [host])
  count = env.params.query["count"].to_i
  system("ping -c #{count} localhost")
  system("dig #{Process.quote(host)}")
  `uptime`
end
