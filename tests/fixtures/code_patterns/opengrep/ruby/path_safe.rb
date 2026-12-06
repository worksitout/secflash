# Sample for sf-rb-path: must stay quiet. Only the file name is kept, the path is checked, or the
# file is looked up by a number.
class FilesController < ApplicationController
  ROOT = Rails.root.join("uploads").to_s

  def download
    send_file Rails.root.join("uploads", File.basename(params[:name]))
  end

  def read
    path = File.expand_path(params[:name], ROOT)
    return head(:forbidden) unless path.start_with?(ROOT)
    @text = File.read(path)
  end

  def show
    @doc = File.read("docs/#{params[:id].to_i}.md")
    @upload = Upload.find(params[:id])
    send_file @upload.stored_path
    record = Upload.where(id: params[:id]).first
    @raw = File.read(record.stored_path)
  end

  def page
    render file: Rails.root.join("public", "404.html")
    render json: { name: params[:name] }
  end
end
