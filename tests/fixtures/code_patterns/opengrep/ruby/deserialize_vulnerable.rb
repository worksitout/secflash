# Sample for sf-rb-deserialize (Rails): must be caught on the marked lines.
require "base64"
require "yaml"

class ImportController < ApplicationController
  def restore
    @cart = Marshal.load(Base64.decode64(params[:cart])) # expect: sf-rb-deserialize
    @prefs = Marshal.load(cookies[:prefs]) # expect: sf-rb-deserialize
  end

  def settings
    @config = YAML.load(params[:config]) # expect: sf-rb-deserialize
    @raw = YAML.unsafe_load(request.body.read) # expect: sf-rb-deserialize
  end
end
