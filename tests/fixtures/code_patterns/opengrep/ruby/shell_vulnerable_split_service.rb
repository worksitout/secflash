# Sample for sf-rb-shell, second half of a two-file case: nothing here reads a visitor's input.
# The host comes from shell_vulnerable_split_controller.rb, and the marked line must be caught.
class HostCheck
  def self.ping(host)
    system("ping -c 1 #{host}") # expect: sf-rb-shell
  end
end
