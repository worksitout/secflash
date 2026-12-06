# Sample for sf-rb-path (Rails): must be caught on the marked lines.
class FilesController < ApplicationController
  def show
    send_file params[:path] # expect: sf-rb-path
  end

  def download
    send_file Rails.root.join("uploads", params[:name]) # expect: sf-rb-path
  end

  def read
    @text = File.read("docs/#{params[:page]}.md") # expect: sf-rb-path
    @lines = File.open(File.join("logs", params[:log])).readlines # expect: sf-rb-path
  end

  def page
    render file: params[:template] # expect: sf-rb-path
  end

  def remove
    File.delete(Rails.root.join("uploads", params[:name])) # expect: sf-rb-path
    FileUtils.rm_rf("tmp/#{cookies[:session_dir]}") # expect: sf-rb-path
  end
end
