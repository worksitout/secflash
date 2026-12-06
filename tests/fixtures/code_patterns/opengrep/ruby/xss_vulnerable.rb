# Sample for sf-rb-xss (Rails): must be caught on the marked lines.
class ProfilesController < ApplicationController
  def show
    @bio = params[:bio].html_safe # expect: sf-rb-xss
    @title = "<h1>#{params[:title]}</h1>".html_safe # expect: sf-rb-xss
  end

  def badge
    render html: "<b>#{params[:name]}</b>".html_safe # expect: sf-rb-xss
  end

  def note
    @note = raw(cookies[:note]) # expect: sf-rb-xss
  end
end
