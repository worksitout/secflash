# Sample for sf-cr-sql (Amber with Granite): must be caught on the marked lines. A raw query
# text built from a parameter.
class PostController < ApplicationController
  def index
    posts = Post.all("WHERE title = '#{params[:title]}'") # expect: sf-cr-sql
    render("index.ecr")
  end
end
