# Sample for sf-rb-ssrf: must stay quiet. The host is fixed, or checked against a list.
require "net/http"

class PreviewsController < ApplicationController
  HOSTS = %w[https://feeds.example.com https://cdn.example.com].freeze

  def show
    @user = HTTParty.get("https://api.example.com/users/#{params[:id]}")
    @repo = Faraday.get("https://api.example.com/repos/" + params[:name])
    @status = Net::HTTP.get(URI("https://status.example.com/"))
    @item = RestClient.get("https://api.example.com/items/#{params[:id].to_i}")
  end

  def feed
    base = params[:base]
    return head(:bad_request) unless HOSTS.include?(base)
    @feed = HTTParty.get(base)
  end

  # A record looked up by the request's token holds stored data, not this request.
  def avatar
    user = User.find_by(token: params[:token])
    @avatar = HTTParty.get(user.avatar_url)
  end

  def hook
    url = params[:url]
    raise ArgumentError unless allowed_url?(url)
    Faraday.post(url, "{}")
  end

  def login_server
    server = params[:server]
    raise ArgumentError unless authorized_login_server?(server)
    Faraday.get(server + "/oauth/token")
  end
end
