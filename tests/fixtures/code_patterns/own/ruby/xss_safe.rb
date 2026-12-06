# Careful version: the visitor's text is escaped before it is marked safe.
class SearchController < ApplicationController
  def index
    @title = "Results for <b>#{ERB::Util.html_escape(params[:q])}</b>".html_safe
  end

  def banner
    @banner = '<b>Sale</b>'.html_safe
  end
end
