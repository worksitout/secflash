# Sample for own-rb-xss: the visitor's text is marked as safe HTML.
class SearchController < ApplicationController
  def index
    @title = "Results for <b>#{params[:q]}</b>".html_safe # expect: own-rb-xss
  end

  def banner
    note = params[:note]
    render html: raw('<p>' + note + '</p>') # expect: own-rb-xss
  end
end
