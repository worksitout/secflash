# Sample for sf-rb-shell: must stay quiet. Arguments are a list, escaped, or numbers.
require "open3"
require "shellwords"

class ToolsController < ApplicationController
  def convert
    system("convert", params[:file], "out.png")
    out, _status = Open3.capture2("grep", params[:q], "app.log")
    IO.popen(["wc", "-l", params[:file]]) { |io| io.read }
    system("convert #{Shellwords.escape(params[:file])} out.png")
    system("convert #{params[:file].shellescape} out.png")
    `sleep #{params[:seconds].to_i}`
    render plain: out
  end

  # Not request data.
  def backup
    target = Rails.root.join("tmp", "backup.sql")
    system("pg_dump app > #{target}")
    `ls #{Rails.root}`
  end
end
