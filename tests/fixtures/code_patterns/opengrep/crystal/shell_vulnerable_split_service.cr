# Sample for sf-cr-shell, second half of a two-file case: nothing here reads what was sent. The
# title comes from shell_vulnerable_split_controller.cr, and the marked line must be caught.
module Reports
  def self.render(title : String) : String
    output = IO::Memory.new
    Process.run("make-report --title '#{title}'", shell: true, output: output) # expect: sf-cr-shell
    output.to_s
  end
end
