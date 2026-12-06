# Sample for sf-rb-shell (Rails): must be caught on the marked lines.
require "open3"

class ToolsController < ApplicationController
  def convert
    system("convert #{params[:file]} out.png") # expect: sf-rb-shell
    listing = `ls #{params[:dir]}` # expect: sf-rb-shell
    other = %x(du -sh #{params[:dir]}) # expect: sf-rb-shell
    out, _status = Open3.capture2("grep " + params[:q] + " app.log") # expect: sf-rb-shell
    IO.popen("wc -l #{params[:file]}") { |io| io.read } # expect: sf-rb-shell
    render plain: listing + other + out
  end

  # The visitor picks the program itself.
  def run
    pid = spawn(params[:tool], "--version") # expect: sf-rb-shell
    Process.wait(pid)
    exec(params[:tool]) # expect: sf-rb-shell
  end
end
