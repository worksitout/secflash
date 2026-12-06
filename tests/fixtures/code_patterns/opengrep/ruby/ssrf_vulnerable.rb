# Sample for sf-rb-ssrf (Rails): must be caught on the marked lines.
require "net/http"
require "open-uri"

class PreviewsController < ApplicationController
  def show
    @page = Net::HTTP.get(URI(params[:url])) # expect: sf-rb-ssrf
    @feed = URI.open(params[:feed]).read # expect: sf-rb-ssrf
    @avatar = HTTParty.get(params[:avatar_url]).body # expect: sf-rb-ssrf
  end

  def hook
    target = "http://#{params[:host]}/hook"
    Faraday.post(target, payload.to_json) # expect: sf-rb-ssrf
    RestClient.get(cookies[:callback]) # expect: sf-rb-ssrf
    conn = Faraday.new(url: params[:base]) # expect: sf-rb-ssrf
    conn.get("/status")
  end
end
